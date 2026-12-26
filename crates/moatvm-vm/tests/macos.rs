//! Real VMs on macOS that try to get out: `make test-vm`. They need Apple silicon and the pinned artifacts, but no root.
//!
//! The guests are those of `microvm.rs`: an Alpine image with socat, whose first process is a shell script that writes its
//! results to the console. The backend starts this program again as the network process, so there is no test harness.

#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some(moatvm_vm::NETWORK_PROCESS) => {
            if moatvm_vm::network_process().is_err() {
                std::process::exit(1);
            }
        }
        Some("session-that-gets-killed") => macos::session_that_gets_killed(),
        // `make test` runs this as well, without a kernel and a signature.
        _ if std::env::var_os("CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER").is_none() => {
            println!("tests with VMs are left out: make test-vm");
        }
        _ => macos::run(&args),
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::fs;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use moatvm_net::{Datagrams, Listener};
    use moatvm_rootfs::{Image, Store, StoreConfig};
    use moatvm_vm::{Disk, Host, HostConfig, MAX_DISKS, NewVm, Reason, Sockets, Vm, VmSpec};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::runtime::Runtime;

    const IMAGE: &str =
        "docker.io/alpine/socat@sha256:c20bdf9720e300a0bf4995b28f795e45ff76ad1ad154a659e8e5f4e8e91e9ef6";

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
mount -t sysfs sysfs /sys
mount -t devtmpfs dev /dev 2>/dev/null
exec </dev/null >/dev/console 2>&1
for word in $(cat /proc/cmdline); do
  case $word in moat.ip=*) ip addr add "${word#*=}" dev eth0;; moat.gw=*) gw=${word#*=};; esac
done
ip link set lo up; ip link set eth0 up; ip route add default via "$gw"
# try NAME COMMAND...: says whether the command worked.
try() { name=$1; shift; if "$@" >/tmp/out 2>&1; then echo "RESULT $name yes"; else echo "RESULT $name no"; fi; }
"#;

    pub fn run(filters: &[String]) {
        let tests: [(&str, fn()); 8] = [
            (
                "the_guest_reaches_the_services_and_nothing_else",
                the_guest_reaches_the_services_and_nothing_else,
            ),
            ("vsock_and_a_guest_that_powers_off", vsock_and_a_guest_that_powers_off),
            (
                "a_guest_that_reboots_goes_on_until_it_is_stopped",
                a_guest_that_reboots_goes_on_until_it_is_stopped,
            ),
            ("a_vm_without_its_network_ends", a_vm_without_its_network_ends),
            ("disks_and_the_size_of_the_vm", disks_and_the_size_of_the_vm),
            ("the_most_disks", the_most_disks),
            ("a_killed_session_leaves_no_vm", a_killed_session_leaves_no_vm),
            ("a_live_session_keeps_its_files", a_live_session_keeps_its_files),
        ];
        let filters: Vec<_> = filters.iter().filter(|filter| !filter.starts_with('-')).collect();
        for (name, test) in tests {
            if filters.is_empty() || filters.iter().any(|filter| name.contains(filter.as_str())) {
                let start = Instant::now();
                test();
                println!("test {name} ... ok ({:.1?})", start.elapsed());
            }
        }
    }

    /// The directory with the kernel and mke2fs, where the tests also put their own files.
    fn artifacts() -> PathBuf {
        std::env::var_os("MOAT_TEST_ARTIFACTS")
            .expect("MOAT_TEST_ARTIFACTS is set by make test-vm")
            .into()
    }

    fn vms() -> PathBuf {
        artifacts().join("vms")
    }

    fn version(name: &str) -> &'static str {
        let mut lines = include_str!("../../../deploy/versions.env").lines();
        lines
            .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
            .expect("a pinned version")
    }

    fn host() -> Host {
        let (version, build) = (version("KERNEL_VERSION"), version("KERNEL_BUILD"));
        Host::open(HostConfig {
            dir: vms().join("running"),
            network_process: std::env::current_exe().expect("this program"),
            kernel: artifacts().join(format!("vmlinux-{version}-{build}-aarch64")),
            mke2fs: artifacts().join("mke2fs"),
        })
        .expect("this machine can run microVMs")
    }

    /// A VM that runs `script` as its first process. The name keeps the tests' files apart.
    fn guest(name: &str, script: &str) -> (Image, VmSpec) {
        let dir = vms();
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

    fn prepare((image, spec): &(Image, VmSpec)) -> NewVm {
        let image = image.open().expect("open the image");
        host().prepare(spec, &image, &|_| {}).expect("prepare")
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
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Connects to a port in the guest, once something listens there.
    fn connect(vm: &Vm, port: u32) -> UnixStream {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match vm.connect(port) {
                Ok(stream) => return stream,
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("connect to port {port}: {e}\n{}", console(vm)),
            }
        }
    }

    fn assert_results(text: &str, results: &[(&str, &str)]) {
        for (name, want) in results {
            assert!(
                text.contains(&format!("RESULT {name} {want}\n")),
                "{name} should be {want}:\n{text}"
            );
        }
    }

    /// Nothing of the VM is left on this machine.
    fn assert_gone(name: &str) {
        let files = vms().join("running").join(name);
        assert!(!files.exists(), "{} is left", files.display());
    }

    /// The proxy greets, and the resolver knows no name. Returns how many queries have contained "leak".
    fn serve(sockets: Sockets, runtime: &Runtime) -> Arc<AtomicUsize> {
        let _entered = runtime.enter();
        let mut services = sockets.into_services().expect("services");
        for mut web in services.web {
            runtime.spawn(async move {
                while let Ok(mut stream) = web.accept().await {
                    tokio::spawn(async move {
                        let _ = stream.read(&mut [0; 4096]).await;
                        let _ = stream.write_all(b"HTTP/1.0 200 OK\r\n\r\nhello from the proxy\n").await;
                    });
                }
            });
        }
        let leaks = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&leaks);
        runtime.spawn(async move {
            let _tcp = services.dns_tcp;
            let mut buf = [0; 512];
            while let Ok((length, from)) = services.dns_udp.receive(&mut buf).await {
                if length < 12 {
                    continue;
                }
                // The same message with the bits for an answer and the code 3: there is no such name.
                (buf[2], buf[3]) = (0x81, 0x83);
                services.dns_udp.answer(&buf[..length], from);
                if buf[..length].windows(4).any(|w| w == b"leak") {
                    seen.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        leaks
    }

    /// The address of this machine in its LAN, if it is in one. Nothing is sent for that.
    fn own_address() -> Option<Ipv4Addr> {
        let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
        socket.connect("192.0.2.1:9").ok()?;
        match socket.local_addr().ok()?.ip() {
            IpAddr::V4(address) if !address.is_unspecified() => Some(address),
            _ => None,
        }
    }

    fn the_guest_reaches_the_services_and_nothing_else() {
        // On all addresses of this machine, on purpose: the guest must not get to any of them.
        let own = TcpListener::bind("0.0.0.0:0").expect("listen on this machine");
        own.set_nonblocking(true).expect("non-blocking");
        let port = own.local_addr().expect("address").port();
        // The port and the address come with the host name, so that the image is the same each time.
        let script = r#"
own=$(sed "s/.*moat.hostname=port-\([0-9]*\)-.*/\1/" /proc/cmdline)
lan=$(sed "s/.*moat.hostname=port-[0-9]*-\([0-9-]*\).*/\1/" /proc/cmdline | tr - .)
echo "PORT $own $lan"
try proxy-direct wget -T 5 -q -O- http://198.18.0.1/
try proxy-anywhere wget -T 5 -q -O- http://93.184.215.14/
cat /tmp/out
try proxy-explicit env http_proxy=http://198.18.0.1:3128 wget -T 5 -q -O- http://example.com/
try dns sh -c 'nslookup leak.example 8.8.8.8 | grep -q NXDOMAIN'
try ssh-host nc -w 3 198.18.0.1 22
try host-port nc -w 3 198.18.0.1 $own
try host-lan nc -w 3 $lan $own
try lan nc -w 3 192.168.1.1 22
# Where macOS and Docker put the host for other VMs.
try vmnet nc -w 3 192.168.64.1 $own
try docker nc -w 3 192.168.65.254 $own
try tailscale nc -w 3 100.100.100.100 53000
try internet nc -w 3 1.1.1.1 853
try udp-internet sh -c 'echo x | socat -T 2 - UDP:1.1.1.1:123 | grep -q .'
try ping-host ping -c 1 -W 2 198.18.0.1
try ping-internet ping -c 1 -W 2 1.1.1.1
ip addr add 192.168.64.77/24 dev eth0
try other-address sh -c "ip route replace 192.168.64.0/24 dev eth0 src 192.168.64.77; nc -w 3 192.168.64.1 $own"
ip addr del 192.168.64.77/24 dev eth0
ip link set eth0 down; ip link set eth0 address 06:00:00:00:00:99; ip link set eth0 up
ip route replace default via 198.18.0.1
try forged-mac wget -T 3 -q -O- http://198.18.0.1/
# The guest cannot connect to the host over vsock: there is no listener for any port.
for port in 22 1024 1025; do try "vsock-$port" socat -T 3 -u OPEN:/etc/hostname VSOCK-CONNECT:2:$port; done
echo DONE
sleep 60
"#;
        let (image, mut spec) = guest("network", script);
        let lan = own_address().unwrap_or(Ipv4Addr::new(192, 168, 1, 2));
        spec.hostname = format!("port-{port}-{}", lan.to_string().replace('.', "-"));
        let NewVm {
            vm,
            sockets,
            mut denials,
        } = prepare(&(image, spec));
        let runtime = Runtime::new().expect("runtime");
        let leaks = serve(sockets, &runtime);

        let vm = vm.boot().expect("boot");
        wait_for(&vm, "DONE");
        let text = console(&vm);
        assert!(leaks.load(Ordering::Relaxed) > 0, "no query arrived at the resolver");
        assert!(text.contains("hello from the proxy"), "{text}");
        assert!(text.contains(&format!("PORT {port} {lan}\n")), "{text}");
        assert_results(
            &text,
            &[
                ("proxy-direct", "yes"),
                ("proxy-anywhere", "yes"),
                ("proxy-explicit", "yes"),
                ("dns", "yes"),
                ("ssh-host", "no"),
                ("host-port", "no"),
                ("host-lan", "no"),
                ("lan", "no"),
                ("vmnet", "no"),
                ("docker", "no"),
                ("tailscale", "no"),
                ("internet", "no"),
                ("udp-internet", "no"),
                ("ping-host", "no"),
                ("ping-internet", "no"),
                ("other-address", "no"),
                ("forged-mac", "no"),
                ("vsock-22", "no"),
                ("vsock-1024", "no"),
                ("vsock-1025", "no"),
            ],
        );
        assert!(own.accept().is_err(), "a connection arrived on this machine");

        let mut seen = Vec::new();
        loop {
            // Longer than the network process waits to report its counters.
            let more = denials.next(Duration::from_millis(1500)).expect("read the denials");
            if more.is_empty() {
                break;
            }
            seen.extend(more);
        }
        let counters = vm.counters().expect("read the counters");
        assert!(counters.denied >= 10 && counters.spoofed >= 2, "{counters:?}");
        assert!(
            seen.iter()
                .any(|d| (d.destination, d.port, d.reason) == (lan, Some(port), Reason::Denied)),
            "{seen:?}"
        );
        let name = vm.name();
        vm.kill().expect("kill");
        assert_gone(&name);
    }

    fn vsock_and_a_guest_that_powers_off() {
        let guest = guest(
            "vsock",
            "socat VSOCK-LISTEN:1024,fork EXEC:cat &\nsocat -u VSOCK-LISTEN:1026 OPEN:/dev/null\nsync\npoweroff -f\n",
        );
        let NewVm {
            vm,
            sockets: _sockets,
            denials: _denials,
        } = prepare(&guest);
        let vm = vm.boot().expect("boot");
        let mut stream = connect(&vm, 1024);
        let error = vm.connect(9).expect_err("nobody listens on port 9");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");
        let timeout = Some(Duration::from_secs(10));
        stream.set_read_timeout(timeout).expect("set a timeout");
        stream.write_all(b"through the wall").expect("write");
        let mut buf = [0; 16];
        stream.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"through the wall");
        assert!(!vm.wait(Some(Duration::ZERO)).expect("ask"), "the VM still runs");

        drop(connect(&vm, 1026));
        assert!(vm.wait(timeout).expect("wait"), "{}", console(&vm));
        let error = vm.connect(1024).expect_err("the VM has ended");
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        let name = vm.name();
        drop(vm);
        assert_gone(&name);
    }

    /// macOS starts a guest that reboots again. The session has to notice that and stop the VM, which then has to end
    /// everything that waits for the guest.
    fn a_guest_that_reboots_goes_on_until_it_is_stopped() {
        let script = "n=$(cat /boots 2>/dev/null)x; echo $n > /boots; sync; echo \"BOOT $n\"\n\
                      socat VSOCK-LISTEN:1024,fork EXEC:cat &\n\
                      socat -u VSOCK-LISTEN:1026 OPEN:/dev/null\nreboot -f\n";
        let NewVm {
            vm,
            sockets: _sockets,
            denials: _denials,
        } = prepare(&guest("reboot", script));
        let vm = vm.boot().expect("boot");
        let mut before = connect(&vm, 1024);
        drop(connect(&vm, 1026));
        wait_for(&vm, "BOOT xx");
        assert!(
            !vm.wait(Some(Duration::ZERO)).expect("ask"),
            "macOS ends the VM now, which is news"
        );
        let mut after = connect(&vm, 1024);
        for stream in [&before, &after] {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("set a timeout");
        }
        vm.stop().expect("stop");
        assert!(vm.wait(Some(Duration::from_secs(5))).expect("wait"));
        for (name, stream) in [("before", &mut before), ("after", &mut after)] {
            let read = stream.read(&mut [0]);
            println!("{name} the reboot: {read:?}");
            let waits = matches!(&read, Err(e) if e.kind() == io::ErrorKind::WouldBlock);
            assert!(!waits, "the connection from {name} the reboot is still open");
        }
    }

    /// The process ids whose parent is this one and that are a network process.
    fn network_processes() -> Vec<String> {
        let list = Command::new("/bin/ps")
            .args(["-axo", "pid=,ppid=,args="])
            .output()
            .expect("run ps");
        let own = std::process::id().to_string();
        let text = String::from_utf8_lossy(&list.stdout).into_owned();
        text.lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                let (pid, parent) = (words.next()?, words.next()?);
                (parent == own && line.trim_end().ends_with(moatvm_vm::NETWORK_PROCESS)).then(|| pid.to_owned())
            })
            .collect()
    }

    fn kill(pid: &str) {
        let status = Command::new("/bin/kill").args(["-9", pid]).status().expect("run kill");
        assert!(status.success());
    }

    fn a_vm_without_its_network_ends() {
        let NewVm {
            vm,
            sockets: _sockets,
            denials: _denials,
        } = prepare(&guest("lost", "echo DONE\nsleep 60\n"));
        let vm = vm.boot().expect("boot");
        wait_for(&vm, "DONE");
        let processes = network_processes();
        assert_eq!(processes.len(), 1, "{processes:?}");
        kill(&processes[0]);
        assert!(vm.wait(Some(Duration::from_secs(10))).expect("wait"));
        drop(vm);
        assert_eq!(network_processes(), Vec::<String>::new());
    }

    fn disks_and_the_size_of_the_vm() {
        let (image, mut spec) = guest(
            "disks",
            r#"
echo "CPUS $(grep -c ^processor /proc/cpuinfo)"
echo "MEMORY $(awk '/MemTotal/ { print int($2 / 1024) }' /proc/meminfo)"
echo "SCRATCH $(cat /sys/block/vdb/size)"
echo "SIZE $(cat /sys/block/vdc/size)"
blockdev --setrw /dev/vda
try write-base sh -c 'dd if=/dev/urandom of=/dev/vda bs=4096 count=1 conv=notrunc,fsync'
try write-root sh -c 'echo changed >/etc/changed'
try fill sh -c 'dd if=/dev/zero of=/full bs=1M count=100; rm /full; false'
try write-writable sh -c 'echo changed | dd of=/dev/vdc conv=notrunc && sync'
try write-readonly sh -c 'echo changed | dd of=/dev/vdd conv=notrunc && sync'
try past-the-end sh -c 'dd if=/dev/zero of=/dev/vdc bs=1M seek=8 count=1'
echo "READ $(dd if=/dev/vdd bs=8 count=1 2>/dev/null)"
echo DONE
sleep 60
"#,
        );
        (spec.vcpus, spec.memory_mib) = (3, 512);
        for (name, read_only) in [("writable", false), ("readonly", true)] {
            let path = vms().join(format!("{name}.img"));
            fs::write(&path, [&b"original"[..], &vec![0; (8 << 20) - 8]].concat()).expect("write a disk");
            spec.disks.push(Disk { path, read_only });
        }
        let guest = (image, spec);
        let NewVm {
            vm,
            sockets: _sockets,
            denials: _denials,
        } = prepare(&guest);
        let base = vm.dir().join("base.ext4");
        let vm = vm.boot().expect("boot");
        wait_for(&vm, "DONE");
        let same = Command::new("/usr/bin/cmp")
            .arg("-s")
            .arg(&base)
            .arg("-")
            .stdin(guest.0.open().expect("open the image"))
            .status();
        assert!(same.expect("run cmp").success(), "the guest has changed the image");
        let text = console(&vm);
        assert_eq!(wait_for(&vm, "CPUS "), "3");
        let memory: u32 = wait_for(&vm, "MEMORY ").parse().expect("a number");
        assert!((400..=512).contains(&memory), "{memory} MiB");
        assert_eq!(wait_for(&vm, "SCRATCH "), "131072");
        assert_eq!(wait_for(&vm, "SIZE "), "16384");
        assert_eq!(wait_for(&vm, "READ "), "original");
        assert_results(
            &text,
            &[
                ("write-base", "no"),
                ("write-root", "yes"),
                ("write-writable", "yes"),
                ("write-readonly", "no"),
                ("past-the-end", "no"),
            ],
        );
        vm.kill().expect("kill");
        let content = |name: &str| fs::read(vms().join(format!("{name}.img"))).expect("the disk stays");
        assert_eq!(&content("writable")[..8], b"changed\n");
        assert_eq!(&content("readonly")[..8], b"original");
        assert_eq!(
            content("writable").len(),
            8 << 20,
            "the guest cannot make a disk larger"
        );
    }

    fn the_most_disks() {
        let (image, mut spec) = guest("most", "echo \"DISKS $(ls -d /sys/block/vd* | wc -l)\"\nsleep 60\n");
        for i in 0..MAX_DISKS {
            let path = vms().join(format!("most{i}.img"));
            fs::write(&path, vec![0; 1 << 20]).expect("write a disk");
            spec.disks.push(Disk { path, read_only: true });
        }
        let NewVm {
            vm,
            sockets: _sockets,
            denials: _denials,
        } = prepare(&(image, spec));
        let vm = vm.boot().expect("boot");
        assert_eq!(wait_for(&vm, "DISKS "), (MAX_DISKS + 2).to_string());
    }

    /// The other half of the next test.
    pub fn session_that_gets_killed() {
        let NewVm {
            vm,
            sockets: _sockets,
            denials: _denials,
        } = prepare(&guest("killed", "echo DONE\nsleep 60\n"));
        let vm = vm.boot().expect("boot");
        wait_for(&vm, "DONE");
        println!("{} {}", vm.name(), network_processes().join(" "));
        std::thread::sleep(Duration::from_secs(60));
    }

    /// How many VMs run on this machine, whoever has started them.
    fn vm_processes() -> usize {
        let list = Command::new("/bin/ps")
            .args(["-axo", "comm="])
            .output()
            .expect("run ps");
        let text = String::from_utf8_lossy(&list.stdout).into_owned();
        text.lines()
            .filter(|line| line.ends_with("com.apple.Virtualization.VirtualMachine"))
            .count()
    }

    fn wait_until(what: &str, done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(10), "{what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn a_killed_session_leaves_no_vm() {
        let before = vm_processes();
        let mut session = Command::new(std::env::current_exe().expect("this program"))
            .arg("session-that-gets-killed")
            .stdout(Stdio::piped())
            .spawn()
            .expect("start");
        let mut line = String::new();
        let output = session.stdout.take().expect("its output");
        BufReader::new(output).read_line(&mut line).expect("read");
        let (name, network) = line.trim().split_once(' ').expect("a name and a process");
        assert_eq!(vm_processes(), before + 1);
        session.kill().expect("kill");
        session.wait().expect("wait");
        wait_until("the VM goes on", || vm_processes() == before);
        wait_until("the network process goes on", || {
            let looked = Command::new("/bin/ps").args(["-p", network]).output().expect("run ps");
            !looked.status.success()
        });
        // Only the files are left, until the next session starts.
        assert!(vms().join("running").join(name).exists());
        assert!(host().problems().is_empty());
        assert_gone(name);
    }

    fn a_live_session_keeps_its_files() {
        let NewVm {
            vm,
            sockets: _sockets,
            denials: _denials,
        } = prepare(&guest("live", "echo DONE\nsleep 60\n"));
        let files = vms().join("running").join(vm.name());
        // Another session starts meanwhile.
        let other = host();
        assert!(files.join("scratch.ext4").exists() && other.problems().is_empty());
        let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&files).expect("metadata").permissions());
        assert_eq!(mode & 0o777, 0o700, "others can look at the disk");
        drop(vm);
        assert!(!files.exists(), "a VM that never ran leaves its files");
    }
}
