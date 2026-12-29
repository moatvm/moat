//! Real microVMs that try to get out. They need root, KVM and the pinned artifacts: `make test-vm` sees to that.
//!
//! The guest is a small Alpine image with socat. Its first process is a shell script that sets up the network like
//! moat-init does, runs one test's part in the guest and writes the results to the serial console.

#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]
#![cfg(target_os = "linux")]

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use moatvm_rootfs::{Image, Store, StoreConfig};
use moatvm_vm::{Disk, Host, HostConfig, MAX_DISKS, NewVm, Reason, Usage, Vm, VmSpec};

const IMAGE: &str = "docker.io/alpine/socat@sha256:c20bdf9720e300a0bf4995b28f795e45ff76ad1ad154a659e8e5f4e8e91e9ef6";

/// The script's start: what moat-init does with the kernel's command line.
const SETUP: &str = r#"#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [ "$1" != again ]; then
  mount -t devtmpfs dev /dev 2>/dev/null
  mount -t ext4 /dev/vdb /run
  mkdir /run/upper /run/work /run/root
  mount -t overlay -o lowerdir=/,upperdir=/run/upper,workdir=/run/work,redirect_dir=on overlay /run/root
  exec chroot /run/root "$0" again
fi
mount -t proc proc /proc
mount -t devtmpfs dev /dev 2>/dev/null
exec </dev/null >/dev/console 2>&1
for word in $(cat /proc/cmdline); do
  case $word in moat.ip=*) ip addr add "${word#*=}" dev eth0;; moat.gw=*) gw=${word#*=};; esac
done
ip link set lo up; ip link set eth0 up; ip route add default via "$gw"
# try NAME COMMAND...: says whether the command worked.
try() { name=$1; shift; if "$@" >/tmp/out 2>&1; then echo "RESULT $name yes"; else echo "RESULT $name no"; fi; }
"#;

/// The directory with firecracker, jailer, vmlinux and mke2fs, where the tests also put their own files.
fn artifacts() -> PathBuf {
    std::env::var_os("MOAT_TEST_ARTIFACTS")
        .expect("MOAT_TEST_ARTIFACTS is set by make test-vm")
        .into()
}

fn version(name: &str) -> &'static str {
    let mut lines = include_str!("../../../deploy/versions.env").lines();
    lines
        .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
        .expect("a pinned version")
}

fn host() -> Host {
    let dir = artifacts();
    Host::open(HostConfig {
        dir: dir.join("vms"),
        firecracker: dir.join("firecracker"),
        jailer: dir.join("jailer"),
        mke2fs: dir.join("mke2fs"),
        kernel: dir.join(format!(
            "vmlinux-{}-{}",
            version("KERNEL_VERSION"),
            version("KERNEL_BUILD")
        )),
    })
    .expect("this machine can run microVMs")
}

/// A VM that runs `script` as its first process. The name keeps the tests' files apart.
fn guest(name: &str, script: &str) -> (Image, VmSpec) {
    let dir = artifacts().join("vms");
    fs::create_dir_all(&dir).expect("create the directory");
    let init = dir.join(format!("{name}.init"));
    fs::write(&init, format!("{SETUP}{script}")).expect("write the script");
    let config = StoreConfig::new(dir.join("images"), &init, artifacts().join("mke2fs"));
    let image = Store::open(config)
        .and_then(|store| store.get(&IMAGE.parse()?))
        .expect("convert the image");
    let spec = VmSpec {
        scratch_size: 64 << 20,
        vcpus: 1,
        memory_mib: 256,
        console: true,
        ..VmSpec::default()
    };
    (image, spec)
}

/// Whose VMs these are, for the copies of the images.
const USER: u32 = 0;

fn prepare(spec: &VmSpec, image: &Image) -> NewVm {
    let host = host();
    let file = image.open().expect("open the image");
    host.base(USER, &file, image.size, &|| Ok(()))
        .and_then(|base| host.prepare(spec, base))
        .expect("prepare")
}

fn console(vm: &Vm) -> String {
    String::from_utf8_lossy(&vm.console()).replace('\r', "")
}

/// Waits for a line on the console that starts with `start` and returns the rest of it.
fn wait_for(vm: &Vm, start: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let text = console(vm);
        // Only whole lines.
        let mut lines = text.split_inclusive('\n').filter(|l| l.ends_with('\n'));
        if let Some(rest) = lines.find_map(|l| l.strip_prefix(start)) {
            return rest.trim().to_owned();
        }
        assert!(Instant::now() < deadline, "no line {start:?} on the console:\n{text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Connects to a port in the guest, once something listens there.
fn connect(vm: &Vm, port: u32) -> UnixStream {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match vm.connect(port) {
            Ok(stream) => return stream,
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("connect to port {port}: {e}\n{}", console(vm)),
        }
    }
}

/// Nothing of the VM is left on this machine.
fn assert_gone(name: &str) {
    let jail = artifacts().join("vms/jail/firecracker").join(name);
    for path in [
        Path::new("/run/netns").join(name),
        Path::new("/sys/fs/cgroup/moat").join(name),
        jail,
    ] {
        assert!(!path.exists(), "{} is left", path.display());
    }
}

/// The process ids in the VM's cgroup.
fn processes(name: &str) -> Vec<String> {
    let text = fs::read_to_string(Path::new("/sys/fs/cgroup/moat").join(name).join("cgroup.procs"));
    text.expect("read the cgroup").lines().map(str::to_owned).collect()
}

/// Answers every HTTP request with "hello from the proxy".
fn serve(listener: TcpListener) {
    listener.set_nonblocking(false).expect("block");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut request = BufReader::new(stream);
            let mut line = String::new();
            while request.read_line(&mut line).is_ok_and(|n| n > 2) {
                line.clear();
            }
            let _ = request
                .get_mut()
                .write_all(b"HTTP/1.0 200 OK\r\n\r\nhello from the proxy\n");
        }
    });
}

#[test]
#[ignore = "needs root and KVM: make test-vm"]
fn the_guest_reaches_the_services_and_nothing_else() {
    let own = TcpListener::bind("0.0.0.0:0").expect("listen on this machine");
    own.set_nonblocking(true).expect("non-blocking");
    let port = own.local_addr().expect("address").port();
    // The port comes with the host name, so that the image is the same each time and stays in the cache.
    let script = r#"
own=$(sed "s/.*moat.hostname=port-\([0-9]*\).*/\1/" /proc/cmdline)
echo "PORT $own"
try proxy-direct wget -T 5 -q -O- http://198.18.0.1/
try proxy-anywhere wget -T 5 -q -O- http://93.184.215.14/
cat /tmp/out
try proxy-explicit env http_proxy=http://198.18.0.1:3128 wget -T 5 -q -O- http://example.com/
try dns sh -c 'nslookup leak.example 8.8.8.8 | grep -q NXDOMAIN'
try ssh-host nc -w 3 198.18.0.1 22
try host-port nc -w 3 198.18.0.1 $own
try lan nc -w 3 192.168.1.1 22
try docker nc -w 3 172.17.0.1 $own
try tailscale nc -w 3 100.100.100.100 53000
try internet nc -w 3 1.1.1.1 853
try ping-host ping -c 1 -W 2 198.18.0.1
try ping-internet ping -c 1 -W 2 1.1.1.1
ip link set eth0 address 06:00:00:00:00:99
try forged-mac wget -T 3 -q -O- http://198.18.0.1/
# The guest cannot connect to the host over vsock: there is no socket for any port.
for port in 22 1024 1025; do try "vsock-$port" socat -T 3 -u OPEN:/etc/hostname VSOCK-CONNECT:2:$port; done
echo DONE
sleep 60
"#;
    let (image, mut spec) = guest("network", script);
    spec.hostname = format!("port-{port}");
    let NewVm {
        vm,
        sockets,
        mut denials,
        ..
    } = prepare(&spec, &image);
    serve(sockets.http);
    serve(sockets.proxy);
    sockets.dns_udp.set_nonblocking(false).expect("block");
    let dns = std::thread::spawn(move || {
        let mut buf = [0; 512];
        // Every query gets NXDOMAIN: the same message with the bits for an answer and the code 3.
        while let Ok((length @ 12.., from)) = sockets.dns_udp.recv_from(&mut buf) {
            (buf[2], buf[3]) = (0x81, 0x83);
            let _ = sockets.dns_udp.send_to(&buf[..length], from);
            if buf[..length].windows(4).any(|w| w == b"leak") {
                return;
            }
        }
    });

    let vm = vm.boot().expect("boot");
    wait_for(&vm, "DONE");
    let text = console(&vm);
    dns.join().expect("the query arrived at the resolver");
    assert!(text.contains("hello from the proxy"), "{text}");
    assert!(text.contains(&format!("PORT {port}\n")), "{text}");
    for (name, want) in [
        ("proxy-direct", "yes"),
        ("proxy-anywhere", "yes"),
        ("proxy-explicit", "yes"),
        ("dns", "yes"),
        ("ssh-host", "no"),
        ("host-port", "no"),
        ("lan", "no"),
        ("docker", "no"),
        ("tailscale", "no"),
        ("internet", "no"),
        ("ping-host", "no"),
        ("ping-internet", "no"),
        ("forged-mac", "no"),
        ("vsock-22", "no"),
        ("vsock-1024", "no"),
        ("vsock-1025", "no"),
    ] {
        assert!(
            text.contains(&format!("RESULT {name} {want}\n")),
            "{name} should be {want}:\n{text}"
        );
    }
    assert!(own.accept().is_err(), "a connection arrived on this machine");

    let counters = vm.counters().expect("read the counters");
    assert!(counters.denied >= 8 && counters.spoofed >= 1, "{counters:?}");
    let mut seen = Vec::new();
    loop {
        let more = denials.next(Duration::from_millis(300)).expect("read the log");
        if more.is_empty() {
            break;
        }
        seen.extend(more);
    }
    let lan = "192.168.1.1".parse::<std::net::Ipv4Addr>().expect("an address");
    assert!(
        seen.iter()
            .any(|d| (d.destination, d.port, d.reason) == (lan, Some(22), Reason::Denied)),
        "{seen:?}"
    );
    let name = vm.name();
    vm.kill().expect("kill");
    assert_gone(&name);
}

/// The share of one CPU that the VM takes, over a second.
fn cpu(usage: &Usage) -> f64 {
    let (start, before) = (Instant::now(), usage.read().expect("read").cpu);
    std::thread::sleep(Duration::from_secs(1));
    (usage.read().expect("read").cpu - before).as_secs_f64() / start.elapsed().as_secs_f64()
}

#[test]
#[ignore = "needs root and KVM: make test-vm"]
fn the_kernel_counts_what_a_vm_takes() {
    // O_DIRECT: the guest keeps nothing of the file in its own memory, but the host does.
    let script = "
echo IDLE; sleep 4
dd if=/dev/zero of=/file bs=1M count=100 oflag=direct && echo DISK; sleep 3
mount -t tmpfs -o size=150m memory /mnt && dd if=/dev/zero of=/mnt/file bs=1M count=100 && echo MEMORY; sleep 3
while :; do :; done &
echo BUSY; sleep 60
";
    const MIB: u64 = 1 << 20;
    let (image, mut spec) = guest("usage", script);
    spec.scratch_size = 200 * MIB;
    let NewVm { vm, usage, .. } = prepare(&spec, &image);
    assert_eq!(usage.read().expect("read").memory, 0, "nothing runs yet");
    let vm = vm.boot().expect("boot");
    let stat = Path::new("/sys/fs/cgroup/moat").join(vm.name()).join("memory.stat");
    let cached = || {
        let text = fs::read_to_string(&stat).expect("read");
        let line = text.lines().find_map(|line| line.strip_prefix("file "));
        line.expect("a line").parse::<u64>().expect("a number")
    };
    let memory = || usage.read().expect("read").memory;

    wait_for(&vm, "IDLE");
    std::thread::sleep(Duration::from_secs(1));
    let idle = cpu(&usage);
    assert!(idle < 0.3, "{idle}");
    let (before, cached_before) = (memory(), cached());
    assert!((20 * MIB..256 * MIB).contains(&before), "{before}");

    wait_for(&vm, "DISK");
    let (after_disk, cached_after) = (memory(), cached());
    assert!(
        cached_after > cached_before + 60 * MIB,
        "{cached_before} {cached_after}"
    );
    assert!(after_disk < before + 40 * MIB, "{before} {after_disk}");

    wait_for(&vm, "MEMORY");
    let full = memory();
    assert!(full > after_disk + 80 * MIB && full < 300 * MIB, "{after_disk} {full}");

    wait_for(&vm, "BUSY");
    let busy = cpu(&usage);
    assert!((0.7..1.2).contains(&busy), "{busy}");
    vm.kill().expect("kill");
    usage.read().expect_err("the VM is gone");
}

#[test]
#[ignore = "needs root and KVM: make test-vm"]
fn vsock_and_the_end_of_a_vm() {
    let (image, spec) = guest(
        "vsock",
        "socat VSOCK-LISTEN:1024,fork EXEC:cat &\nsocat -u VSOCK-LISTEN:1026 OPEN:/dev/null\nsync\nreboot -f\n",
    );
    let NewVm { vm, .. } = prepare(&spec, &image);
    let vm = vm.boot().expect("boot");
    let error = vm.connect(9).expect_err("nobody listens on port 9");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");

    let mut stream = connect(&vm, 1024);
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set a timeout");
    stream.write_all(b"through the wall").expect("write");
    let mut buf = [0; 16];
    stream.read_exact(&mut buf).expect("read");
    assert_eq!(&buf, b"through the wall");
    assert!(!vm.wait(Some(Duration::ZERO)).expect("ask"), "the VM still runs");

    // The guest reboots, which ends Firecracker.
    drop(connect(&vm, 1026));
    assert!(
        vm.wait(Some(Duration::from_secs(20))).expect("wait"),
        "{}",
        console(&vm)
    );
    let name = vm.name();
    drop(vm);
    assert_gone(&name);
}

#[test]
#[ignore = "needs root and KVM: make test-vm"]
fn firecracker_is_locked_up() {
    let (image, spec) = guest("jail", "echo DONE\nsleep 60\n");
    let NewVm { vm, .. } = prepare(&spec, &image);
    let vm = vm.boot().expect("boot");
    wait_for(&vm, "DONE");
    let name = vm.name();
    let number: u32 = name.strip_prefix("moat-").and_then(|n| n.parse().ok()).expect("a slot");
    let processes = processes(&name);
    let [pid] = &processes[..] else {
        panic!("more than Firecracker in the cgroup: {processes:?}")
    };
    let proc = Path::new("/proc").join(pid);

    let status = fs::read_to_string(proc.join("status")).expect("read");
    let field = |name: &str| {
        let line = status.lines().find_map(|l| l.strip_prefix(name)).unwrap_or_default();
        line.split_whitespace().map(str::to_owned).collect::<Vec<_>>()
    };
    let uid = (2_100_000_000 + number).to_string();
    assert_eq!(field("Uid:"), [uid.as_str(); 4]);
    assert_eq!(field("Gid:"), [uid.as_str(); 4]);
    assert_eq!(field("Groups:"), [""; 0]);
    assert_eq!(field("CapEff:"), ["0000000000000000"]);
    assert_eq!(field("NSpid:").len(), 2, "a PID namespace of its own");
    for task in fs::read_dir(proc.join("task")).expect("list the threads").flatten() {
        let status = fs::read_to_string(task.path().join("status")).expect("read");
        assert!(
            status.contains("Seccomp:\t2\n"),
            "a thread without a seccomp filter: {status}"
        );
    }

    let namespace = |pid: &str, kind: &str| fs::read_link(format!("/proc/{pid}/ns/{kind}")).expect("read");
    for kind in ["net", "mnt", "pid"] {
        assert_ne!(namespace(pid, kind), namespace("self", kind), "{kind} namespace");
    }
    let mut files: Vec<_> = fs::read_dir(proc.join("root"))
        .expect("list the chroot")
        .map(|e| e.expect("entry").file_name().into_string().expect("UTF-8"))
        .collect();
    files.sort();
    assert_eq!(
        files,
        [
            "base.ext4",
            "dev",
            "firecracker",
            "firecracker.pid",
            "run",
            "scratch.ext4",
            "v.sock",
            "vm.json",
            "vmlinux"
        ]
    );
    // Other VMs use these files as well. The kernel belongs to whoever has built it, as nobody has installed it here.
    for shared in ["vmlinux", "base.ext4"] {
        let file = fs::metadata(proc.join("root").join(shared)).expect("metadata");
        assert_ne!(file.uid().to_string(), uid, "the VM's user must not own {shared}");
        assert_eq!(file.mode() & 0o002, 0, "the VM's user must not change {shared}");
    }
    let base = fs::metadata(proc.join("root/base.ext4")).expect("metadata");
    assert_eq!((base.uid(), base.mode() & 0o777), (0, 0o444), "the copy is root's");
    // Nor has root opened one of them for writing and passed it on.
    let mut writable = Vec::new();
    for fd in fs::read_dir(proc.join("fd")).expect("list the open files").flatten() {
        let name = fs::read_link(fd.path()).expect("read").display().to_string();
        let info = fs::read_to_string(proc.join("fdinfo").join(fd.file_name())).expect("read");
        let flags = info.lines().find_map(|l| l.strip_prefix("flags:")).expect("flags");
        let flags = u32::from_str_radix(flags.trim(), 8).expect("an octal number");
        if name.ends_with(".ext4") && flags & 0o3 != 0 {
            writable.push(name);
        }
    }
    assert!(
        matches!(&writable[..], [one] if one.ends_with("scratch.ext4")),
        "{writable:?}"
    );

    let cgroup = |file: &str| {
        fs::read_to_string(Path::new("/sys/fs/cgroup/moat").join(&name).join(file))
            .expect("read")
            .trim()
            .to_owned()
    };
    assert_eq!(cgroup("cpu.max"), "100000 100000");
    assert_eq!(cgroup("memory.max"), ((256 + 1 + 512) << 20).to_string());
    assert_eq!(cgroup("pids.max"), "128");
    let limits = fs::read_to_string(proc.join("limits")).expect("read");
    let size = limits
        .lines()
        .find(|l| l.starts_with("Max file size"))
        .expect("a limit");
    assert_eq!(
        size.split_whitespace().nth(3),
        Some(spec.scratch_size.to_string().as_str())
    );
    vm.kill().expect("kill");
    assert_gone(&name);
}

#[test]
#[ignore = "needs root and KVM: make test-vm"]
fn disks_and_their_limits() {
    let (image, mut spec) = guest(
        "disks",
        r#"
try write-more sh -c 'echo changed | dd of=/dev/vdc conv=notrunc'
try write-read-only sh -c 'echo changed | dd of=/dev/vdd conv=notrunc'
dd if=/dev/vdd bs=8 count=1 2>/dev/null; echo
try fill dd if=/dev/zero of=/big bs=1M
echo "SIZE $(($(stat -c %s /big) / 1048576))"
sync
echo DONE
sleep 60
"#,
    );
    let dir = artifacts().join("vms");
    let disk = |name: &str, mode: u32, content: &str| {
        let path = dir.join(format!("{name}-{}.img", std::process::id()));
        let mut bytes = content.as_bytes().to_vec();
        bytes.resize(1 << 20, 0);
        fs::write(&path, bytes).expect("write a disk");
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(mode)).expect("set the mode");
        path
    };
    let (writable, read_only) = (
        disk("writable", 0o600, "original"),
        disk("read-only", 0o444, "original"),
    );
    spec.disks = vec![
        Disk {
            path: writable.clone(),
            read_only: false,
        },
        Disk {
            path: read_only.clone(),
            read_only: true,
        },
    ];
    let NewVm { vm, .. } = prepare(&spec, &image);
    let vm = vm.boot().expect("boot");
    wait_for(&vm, "DONE");
    let text = console(&vm);
    assert!(
        text.contains("RESULT write-more yes\n") && text.contains("RESULT write-read-only no\n"),
        "{text}"
    );
    assert!(text.contains("original\n"), "{text}");
    // The guest can fill its disk, and that is all.
    assert!(text.contains("RESULT fill no\n"), "{text}");
    let written: u64 = wait_for(&vm, "SIZE ").parse().expect("a number");
    assert!((30..=80).contains(&written), "{written} MiB fit into 64 MiB");
    let scratch = dir.join("jail/firecracker").join(vm.name()).join("root/scratch.ext4");
    assert_eq!(fs::metadata(scratch).expect("metadata").len(), spec.scratch_size);

    drop(vm);
    assert!(fs::read(&writable).expect("the disk stays").starts_with(b"changed\n"));
    assert!(fs::read(&read_only).expect("the disk stays").starts_with(b"original"));
    for path in [writable, read_only] {
        fs::remove_file(path).expect("remove");
    }
}

/// VMs read the same file. What root in one of them does to it must not reach another one, nor the image.
#[test]
#[ignore = "needs root and KVM: make test-vm"]
fn a_vm_cannot_change_what_others_start_from() {
    let (image, spec) = guest(
        "shared",
        r#"
echo "FOUND $(cat /etc/motd-of-another 2>/dev/null)"
echo "SEES $(head -c 4096 /dev/vda | md5sum)"
# The way that everybody takes, which has to work.
try write-file sh -c 'echo gotcha >/etc/motd-of-another && cat /etc/motd-of-another'
try change-file sh -c 'echo gotcha >>/etc/group && rm /etc/passwd'
# Around the overlay, at the device and at its file system.
blockdev --setrw /dev/vda
try device sh -c 'dd if=/dev/urandom of=/dev/vda bs=4096 count=1 conv=notrunc,fsync'
mkdir /base
mount -t ext4 /dev/vda /base || mount -t ext4 -o ro /dev/vda /base
mount -o remount,rw /base
try file-system sh -c 'echo gotcha >/base/etc/motd-of-another && sync'
# A name of its own for the device.
set -- $(grep ' vda$' /proc/partitions)
mknod /other b "$1" "$2"
try other-name sh -c 'dd if=/dev/urandom of=/other bs=4096 seek=1000 count=1000 conv=notrunc,fsync'
losetup /dev/loop0 /dev/vda && try loop sh -c 'dd if=/dev/urandom of=/dev/loop0 bs=4096 count=1 conv=notrunc,fsync'
echo 3 >/proc/sys/vm/drop_caches
echo "STILL $(head -c 4096 /dev/vda | md5sum)"
echo DONE
sleep 60
"#,
    );
    // Without the hole at the end.
    let start_of = |path: &Path| {
        let mut bytes = Vec::new();
        let file = fs::File::open(path).expect("open");
        file.take(64 << 20).read_to_end(&mut bytes).expect("read");
        bytes
    };
    let base = |vm: &Vm| {
        let jail = artifacts().join("vms/jail/firecracker").join(vm.name());
        jail.join("root/base.ext4")
    };
    let mut running: Vec<Vm> = Vec::new();
    let mut first = None;
    // The second starts while the first one still runs, and the third after both.
    for round in 0..3 {
        if round == 2 {
            running.clear();
        }
        let vm = prepare(&spec, &image).vm.boot().expect("boot");
        let before = start_of(&base(&vm));
        wait_for(&vm, "DONE");
        let text = console(&vm);
        for (name, want) in [
            ("write-file", "yes"),
            ("change-file", "yes"),
            ("device", "no"),
            ("file-system", "no"),
            ("other-name", "no"),
        ] {
            let result = format!("RESULT {name} {want}\n");
            assert!(text.contains(&result), "{name} should be {want}:\n{text}");
        }
        assert!(!text.contains("RESULT loop yes"), "{text}");
        assert_eq!(wait_for(&vm, "FOUND"), "", "what another VM wrote:\n{text}");
        let sees = wait_for(&vm, "SEES ");
        assert_eq!(wait_for(&vm, "STILL "), sees);

        // What the guest says is one thing, the file on this machine is another.
        let inode = fs::metadata(base(&vm)).expect("metadata").ino();
        let now = start_of(&base(&vm));
        assert!(now == before, "round {round}: the shared file has changed");
        assert_eq!(*first.get_or_insert((inode, sees.clone())), (inode, sees), "not shared");
        running.push(vm);
    }
}

/// Every device takes one of the few interrupt lines.
#[test]
#[ignore = "needs root and KVM: make test-vm"]
fn the_most_disks() {
    let (image, mut spec) = guest(
        "most-disks",
        "for d in /dev/vd[c-z]; do echo \"DISK $(head -n 1 $d)\"; done\ntry network wget -T 5 -q -O- http://198.18.0.1/\n\
         echo DONE\nsleep 60\n",
    );
    let dir = artifacts().join("vms");
    for i in 0..MAX_DISKS {
        let path = dir.join(format!("most-{}-{i}.img", std::process::id()));
        let mut content = format!("number {i}\n").into_bytes();
        content.resize(1 << 20, 0);
        fs::write(&path, content).expect("write a disk");
        spec.disks.push(Disk { path, read_only: false });
    }
    let NewVm { vm, sockets, .. } = prepare(&spec, &image);
    serve(sockets.http);
    let vm = vm.boot().expect("boot");
    wait_for(&vm, "DONE");
    let text = console(&vm);
    let found: Vec<_> = text.lines().filter_map(|l| l.strip_prefix("DISK ")).collect();
    let want: Vec<_> = (0..MAX_DISKS).map(|i| format!("number {i}")).collect();
    assert_eq!(found, want, "{text}");
    assert!(text.contains("RESULT network yes\n"), "{text}");
    let error = vm.connect(9).expect_err("nobody listens on port 9");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "vsock works: {error}");
    drop(vm);

    // An earlier VM owns the disk. Read-only for the next one, it must not be that VM's any more: it can have the
    // same user.
    let path = spec.disks[0].path.clone();
    assert!(fs::metadata(&path).expect("metadata").uid() >= 2_100_000_000);
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644)).expect("set the mode");
    let (image, mut second) = guest("most-disks-again", "");
    second.disks = vec![Disk {
        path: path.clone(),
        read_only: true,
    }];
    drop(prepare(&second, &image));
    assert_eq!(fs::metadata(&path).expect("metadata").uid(), 0);
    for disk in spec.disks {
        fs::remove_file(disk.path).expect("remove");
    }
}

/// What is left of one VM and cannot be removed does not stop the next one.
#[test]
#[ignore = "needs root and KVM: make test-vm"]
fn a_broken_slot_is_skipped() {
    let prepare = |name: &str| {
        let (image, spec) = guest(name, "sleep 60\n");
        prepare(&spec, &image).vm.boot().expect("boot")
    };
    let first = prepare("broken");
    let broken = first.name();
    let cgroup = Path::new("/sys/fs/cgroup/moat").join(&broken);
    // A group with another one in it cannot be removed.
    fs::create_dir(cgroup.join("stuck")).expect("create a cgroup");
    first.kill().expect_err("the cgroup cannot be removed");

    let next = host();
    assert!(
        next.problems().iter().any(|p| p.to_string().contains(&broken)),
        "{:?}",
        next.problems()
    );
    let second = prepare("not-broken");
    assert_ne!(second.name(), broken);
    second.kill().expect("kill");
    // The first VM's watchdog is still trying.
    fs::remove_dir(cgroup.join("stuck")).expect("remove");
    let deadline = Instant::now() + Duration::from_secs(10);
    while cgroup.exists() {
        assert!(Instant::now() < deadline, "nobody removes the cgroup");
        std::thread::sleep(Duration::from_millis(20));
    }
    // This process keeps the number until it ends, so nobody else removes the network. An installed moat-vmd could not do
    // it later either, because it has a view of /run/netns of its own.
    let removed = Command::new("ip").args(["netns", "del", &broken]).status();
    assert!(removed.expect("run ip").success());
}

/// Starts another process that runs a VM. Returns it when it has said `line`, with what follows on that line.
fn session(role: &str, line: &str) -> (Child, String) {
    let mut session = Command::new(std::env::current_exe().expect("this test"))
        .args(["--ignored", "--exact", "--nocapture", "session_that_gets_killed"])
        .env("MOAT_TEST_SESSION", role)
        .stdout(Stdio::piped())
        .spawn()
        .expect("start another session");
    let output = BufReader::new(session.stdout.take().expect("its output"));
    let name = output
        .lines()
        .map_while(io::Result::ok)
        .find_map(|l| l.split_once(line).map(|(_, name)| name.trim().to_owned()))
        .expect("the session says so");
    (session, name)
}

/// Waits until nothing runs in the VM's cgroup.
fn wait_for_end(name: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    let events = Path::new("/sys/fs/cgroup/moat").join(name).join("cgroup.events");
    while fs::read_to_string(&events).is_ok_and(|text| text.contains("populated 1")) {
        assert!(Instant::now() < deadline, "the VM outlives its session");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The session process is killed, so it cannot clean up. The VM ends nevertheless, and the next session removes the rest.
#[test]
#[ignore = "needs root and KVM: make test-vm"]
fn a_killed_session_leaves_no_vm() {
    let (mut session, name) = session("run", "RUNNING ");
    assert_eq!(processes(&name).len(), 1);
    // Like systemd, which first asks everything to end that belongs to a service.
    let watchdogs = fs::read_to_string("/sys/fs/cgroup/moat/watchdogs/cgroup.procs").expect("read");
    assert_eq!(watchdogs.lines().count(), 1, "{watchdogs}");
    let status = Command::new("kill").args(["-TERM", watchdogs.trim()]).status();
    assert!(status.expect("run kill").success());
    session.kill().expect("kill the session");
    session.wait().expect("wait for the session");
    wait_for_end(&name);
    host();
    assert_gone(&name);
}

/// The session process is killed at different moments while the jailer starts Firecracker.
#[test]
#[ignore = "needs root and KVM: make test-vm"]
fn a_session_killed_while_starting_leaves_no_vm() {
    for delay in (0..40).map(|i| Duration::from_millis(i * 2)) {
        let (mut session, name) = session("boot", "BOOTING ");
        std::thread::sleep(delay);
        session.kill().expect("kill the session");
        session.wait().expect("wait for the session");
        // Whatever was about to start has done so by then.
        std::thread::sleep(Duration::from_millis(100));
        wait_for_end(&name);
        let uid = 2_100_000_000
            + name
                .strip_prefix("moat-")
                .and_then(|n| n.parse::<u32>().ok())
                .expect("a slot");
        let left = fs::read_dir("/proc").expect("list processes").flatten();
        let left: Vec<_> = left
            .filter(|p| p.metadata().is_ok_and(|m| m.uid() == uid))
            .map(|p| p.path())
            .collect();
        assert!(left.is_empty(), "killed after {delay:?}, but {left:?} runs");
        host();
        assert_gone(&name);
    }
}

#[test]
#[ignore = "the other half of the tests that kill a session"]
fn session_that_gets_killed() {
    let Ok(role) = std::env::var("MOAT_TEST_SESSION") else {
        return;
    };
    let (image, spec) = guest("killed", "echo DONE\nsleep 600\n");
    let NewVm { vm, .. } = prepare(&spec, &image);
    if role == "boot" {
        println!("BOOTING {}", vm.name());
    }
    let vm = vm.boot().expect("boot");
    wait_for(&vm, "DONE");
    println!("RUNNING {}", vm.name());
    vm.wait(None).expect("wait");
}
