//! `moat-init` as PID 1 in a Firecracker microVM. Needs KVM; run it with `make test-init-vm`, which says what else.
//!
//! The VM here has neither a jail nor a firewall. It is there to test the init, not the isolation.
#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]
#![cfg(target_os = "linux")]

use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use moatvm_proto::host::{Dial, Event, Guest, Limits};
use moatvm_proto::{Error, Exec, PORT, Request, WinSize, frame};

const LIMITS: Limits = Limits {
    bytes: 64 << 20,
    time: Duration::from_secs(30),
};
const NETWORK: &str = "moat.ip=198.18.0.2/30 moat.gw=198.18.0.1 moat.dns=198.18.0.1 moat.hostname=probe";

fn artifact(name: &str) -> PathBuf {
    let path = env::var_os(name).unwrap_or_else(|| panic!("{name} is not set, see make test-init-vm"));
    fs::canonicalize(&path).unwrap_or_else(|err| panic!("{name}={}: {err}", path.display()))
}

/// A directory for all tests, with a root file system that the VMs share.
static DIR: LazyLock<PathBuf> = LazyLock::new(|| {
    // In the target directory, and always the same one: nothing piles up.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("moat-init-vm");
    let _ = fs::remove_dir_all(&dir);
    let root = dir.join("root");
    // No /sys and no /tmp: init has to make them. /dev is where the kernel mounts devtmpfs, and init needs /proc and
    // /run before it can write.
    for path in ["sbin", "bin", "etc", "dev", "proc", "run", "home/agent", "opt/tool"] {
        fs::create_dir_all(root.join(path)).expect("mkdir");
    }
    for (name, path) in [
        ("MOAT_INIT", "sbin/moat-init"),
        ("MOAT_BUSYBOX", "bin/busybox"),
        ("MOAT_VSOCK_PROBE", "bin/vsock_probe"),
    ] {
        fs::copy(artifact(name), root.join(path)).expect(name);
    }
    for applet in [
        "sh",
        "cat",
        "date",
        "id",
        "stty",
        "wget",
        "sleep",
        "ls",
        "ps",
        "head",
        "sha256sum",
        "hostname",
        "ulimit",
        "nc",
        "mount",
    ] {
        symlink("busybox", root.join("bin").join(applet)).expect("link");
    }
    fs::write(
        root.join("etc/passwd"),
        "root:x:0:0::/root:/bin/sh\nagent:x:1000:1000::/home/agent:/bin/sh\n",
    )
    .expect("passwd");
    fs::write(root.join("opt/tool/file"), "tool\n").expect("file");
    fs::write(root.join("etc/group"), "root:x:0:\nagent:x:1000:\n").expect("group");
    // As in images made for systemd: a link that leads nowhere here.
    symlink("../run/systemd/resolve/stub-resolv.conf", root.join("etc/resolv.conf")).expect("link");
    make_disk(&dir.join("root.ext4"), Some(&root));
    dir
});

/// Makes a disk of 256 MiB, with the files of `root` if there is one.
fn make_disk(path: &Path, root: Option<&Path>) {
    let mut command = Command::new("mkfs.ext4");
    command.args(["-q", "-F", "-O", "^has_journal"]);
    if let Some(root) = root {
        command.arg("-d").arg(root);
    }
    let output = command.arg(path).arg("256M").output().expect("mkfs.ext4");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

struct Vm {
    firecracker: Child,
    dir: PathBuf,
}

impl Vm {
    /// Boots as `moat run` does, from a disk that other VMs use as well and with one of its own for what is written.
    fn boot(params: &str, network: bool) -> Self {
        Self::start(params, network, true)
    }

    /// Without `scratch`, the root disk is a copy that the VM writes to.
    fn start(params: &str, network: bool, scratch: bool) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);

        let dir = DIR.join(format!("vm{}", NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&dir).expect("mkdir");
        let text = |path: &Path| serde_json::to_string(path).expect("UTF-8");
        let drive = |id: &str, path: &Path, root: bool, read_only: bool| {
            let path = text(path);
            format!(
                r#"{{"drive_id": "{id}", "path_on_host": {path}, "is_root_device": {root}, "is_read_only": {read_only}}}"#
            )
        };
        let shared = DIR.join("root.ext4");
        let own = dir.join("own.ext4");
        let (drives, params) = if scratch {
            make_disk(&own, None);
            let drives = [drive("base", &shared, true, true), drive("scratch", &own, false, false)];
            (drives.join(", "), format!("{params} moat.scratch=/dev/vdb"))
        } else {
            fs::copy(&shared, &own).expect("copy");
            (drive("root", &own, true, false), params.to_owned())
        };
        let interfaces = if network {
            r#"[{"iface_id": "eth0", "host_dev_name": "tap0"}]"#
        } else {
            "[]"
        };
        let config = format!(
            r#"{{
                "boot-source": {{"kernel_image_path": {},
                    "boot_args": "reboot=k panic=1 quiet init=/sbin/moat-init {params}"}},
                "drives": [{drives}],
                "machine-config": {{"vcpu_count": 2, "mem_size_mib": 256}},
                "network-interfaces": {interfaces},
                "vsock": {{"guest_cid": 3, "uds_path": {}}}
            }}"#,
            text(&artifact("MOAT_KERNEL")),
            text(&dir.join("vsock")),
        );
        fs::write(dir.join("vm.json"), config).expect("config");
        let log = fs::File::create(dir.join("console")).expect("console");
        let firecracker = Command::new(artifact("MOAT_FIRECRACKER"))
            .args(["--no-api", "--config-file"])
            .arg(dir.join("vm.json"))
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("clone"))
            .stderr(log)
            .spawn()
            .expect("firecracker");
        Self { firecracker, dir }
    }

    /// Boots and waits for `moat-init`.
    fn ready(params: &str, network: bool) -> Self {
        let vm = Self::boot(params, network);
        if let Err(err) = vm.guest().wait_ready(Duration::from_secs(20)) {
            panic!("{err}\n{}", vm.console());
        }
        vm
    }

    fn console(&self) -> String {
        String::from_utf8_lossy(&fs::read(self.dir.join("console")).unwrap_or_default()).into_owned()
    }

    fn guest(&self) -> Guest<impl Dial> {
        let path = self.dir.join("vsock");
        Guest::new(move |port| dial(&path, port))
    }

    /// Runs a shell script and returns its output, standard error behind standard output.
    fn sh(&self, user: &str, script: &str) -> String {
        let done = self.guest().run(&sh(user, script), LIMITS).expect("run");
        String::from_utf8_lossy(&[done.stdout, done.stderr].concat()).into_owned()
    }

    fn wait_exit(&mut self, timeout: Duration) -> Duration {
        let start = Instant::now();
        while self.firecracker.try_wait().expect("wait").is_none() {
            assert!(start.elapsed() < timeout, "the VM still runs\n{}", self.console());
            thread::sleep(Duration::from_millis(5));
        }
        start.elapsed()
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.firecracker.kill();
        let _ = self.firecracker.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Firecracker's handshake for a connection to a port in the guest.
fn dial(path: &Path, port: u32) -> io::Result<UnixStream> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    stream.write_all(format!("CONNECT {port}\n").as_bytes())?;
    let mut answer = Vec::new();
    let mut byte = [0];
    // Byte by byte: what comes after the line belongs to the connection.
    while answer.last() != Some(&b'\n') && answer.len() < 32 {
        stream.read_exact(&mut byte)?;
        answer.push(byte[0]);
    }
    if !answer.starts_with(b"OK ") {
        return Err(io::ErrorKind::ConnectionRefused.into());
    }
    stream.set_read_timeout(None)?;
    Ok(stream)
}

fn sh(user: &str, script: &str) -> Exec {
    Exec {
        args: ["sh", "-c", script].map(str::to_owned).to_vec(),
        user: user.to_owned(),
        ..Exec::default()
    }
}

#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn the_guest_is_set_up() {
    let vm = Vm::ready(NETWORK, true);
    #[rustfmt::skip]
    let cases = [
        ("", "hostname; cat /etc/hostname; echo $HOSTNAME", "probe\nprobe\nprobe\n"),
        ("", "cat /etc/resolv.conf", "nameserver 198.18.0.1\n"),
        ("", "cat /proc/1/comm", "moat-init\n"),
        ("agent", "id -u; id -g; echo $HOME; cd; pwd", "1000\n1000\n/home/agent\n/home/agent\n"),
        ("agent", "echo a >/tmp/a; echo b >/dev/shm/b; cat /tmp/a /dev/shm/b; echo c >/dev/null", "a\nb\n"),
        ("agent", "echo out >/dev/stdout; echo err >/dev/stderr", "out\nerr\n"),
        ("agent", "ulimit -Sn; ulimit -Hn; cat /proc/sys/vm/max_map_count", "65536\n1048576\n1048576\n"),
        ("agent", "grep processes /proc/self/limits | tr -s ' '", "Max processes 4096 4096 processes \n"),
        ("", "echo x >/written; cat /written", "x\n"),
        ("", "ls -d /run /sys/class /proc/self/fd", "/proc/self/fd\n/run\n/sys/class\n"),
        // The root is the overlay, and what it is made of is out of sight.
        ("", "grep ' / ' /proc/mounts | cut -d ' ' -f 1,3; ls /run", "overlay overlay\n"),
        ("", "grep -c /dev/vd /proc/mounts", "0\n"),
        ("", "echo x 2>/dev/null >/dev/vda || echo no", "no\n"),
        // A directory that is on the shared disk is renamed. If that fails, mv makes a copy, which is another file.
        (
            "",
            "stat -c %d:%i /opt/tool/file >/tmp/file; mv /opt/tool /opt/other; stat -c %d:%i /opt/other/file |
                diff /tmp/file - && cat /opt/other/file && ls /opt",
            "tool\nother\n",
        ),
    ];
    for (user, script, want) in cases {
        assert_eq!(vm.sh(user, script), want, "{script}\n{}", vm.console());
    }
}

/// What one VM writes is not there for the next one, although both start from the same disk.
#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn what_is_written_is_gone_with_the_vm() {
    let content = || fs::read(DIR.join("root.ext4")).expect("read");
    let before = content();
    for _ in 0..2 {
        let vm = Vm::ready("", false);
        let out = vm.sh(
            "",
            "ls /written; cat /etc/group; echo gone >/etc/group; echo x >/written; rm /etc/passwd; sync; ls /etc",
        );
        assert!(out.contains("agent:x:1000:"), "{out}");
        assert!(out.contains("/written: No such file"), "{out}");
        assert!(out.contains("group\n") && !out.contains("passwd"), "{out}");
    }
    assert!(content() == before, "a VM has changed the disk");
}

#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn without_a_disk_of_its_own_the_root_is_writable() {
    let vm = Vm::start("", false, false);
    vm.guest().wait_ready(Duration::from_secs(20)).expect("ready");
    let out = vm.sh(
        "",
        "echo x >/written; cat /written; grep ' / ' /proc/mounts | cut -d ' ' -f 3",
    );
    assert_eq!(out, "x\next4\n", "{}", vm.console());
}

#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn network() {
    let vm = Vm::ready(NETWORK, true);
    let server = TcpListener::bind("198.18.0.1:8000").expect("listen on tap0");
    let answer = thread::spawn(move || {
        let (stream, peer) = server.accept().expect("accept");
        let mut lines = BufReader::new(&stream).lines();
        while lines.next().is_some_and(|line| line.is_ok_and(|line| !line.is_empty())) {}
        write!(&stream, "HTTP/1.0 200 OK\r\n\r\nhello").expect("answer");
        peer.ip().to_string()
    });
    assert_eq!(vm.sh("agent", "wget -q -O - http://198.18.0.1:8000/"), "hello");
    assert_eq!(answer.join().expect("no panic"), "198.18.0.2");
    // Loopback, and the default route.
    let routes = vm.sh("", "cat /proc/net/route");
    assert!(routes.contains("eth0\t00000000\t010012C6"), "{routes}");
    let out = vm.sh("agent", "nc -l -p 3000 -e echo served & sleep 0.3; nc 127.0.0.1 3000");
    assert_eq!(out, "served\n");
}

#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn only_the_host_reaches_init() {
    let vm = Vm::ready("", false);
    for user in ["", "agent"] {
        let out = vm.sh(user, "vsock_probe");
        assert_eq!(out.lines().count(), 12, "{out}");
        assert!(!out.contains("ANSWERED"), "{out}");
        println!("as {user:?}:\n{out}");
    }
    vm.guest().wait_ready(Duration::from_secs(5)).expect("still there");
}

#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn nothing_is_lost_on_the_way() {
    let vm = Vm::ready("", false);
    let content: Vec<u8> = (0..20_000_000_u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let guest = vm.guest();
    guest
        .put_file("/work/in", 0o644, "agent", &content[..], LIMITS.time)
        .expect("put");
    let mut back = Vec::new();
    guest.get_file("/work/in", &mut back, LIMITS).expect("get");
    assert!(back == content, "{} bytes came back", back.len());
    // The end of the output, right before the program and the connection end.
    for _ in 0..50 {
        let done = guest.run(&sh("agent", "head -c 300000 /work/in"), LIMITS).expect("run");
        assert!(done.stdout == content[..300_000], "{} bytes", done.stdout.len());
    }
}

#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn a_terminal() {
    let vm = Vm::ready("", false);
    let mut exec = sh(
        "agent",
        "stty size; echo ours >/dev/tty; ls -l /proc/self/fd/0; exec cat",
    );
    exec.tty = Some(WinSize { rows: 40, cols: 100 });
    let mut process = vm.guest().exec(&exec).expect("exec");
    let mut seen = String::new();
    // Control-D ends cat.
    process.stdin.write_all(b"typed\n\x04").expect("type");
    let exit = loop {
        match process.output.next().expect("output") {
            Event::Stdout(bytes) | Event::Stderr(bytes) => seen += &String::from_utf8_lossy(&bytes),
            Event::Exit(exit) => break exit,
        }
    };
    assert_eq!(exit.code, 0, "{seen}");
    for want in ["40 100", "ours", "/dev/pts/0", "typed\r\n"] {
        assert!(seen.contains(want), "{want:?} in {seen:?}");
    }
}

#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn a_lost_connection_kills_the_program() {
    let vm = Vm::ready("", false);
    for fill_input in [false, true] {
        let mut process = vm.guest().exec(&sh("", "echo up; exec sleep 4321")).expect("exec");
        assert_eq!(process.output.next().expect("output"), Event::Stdout(b"up\n".to_vec()));
        if fill_input {
            let mut stdin = process.stdin;
            thread::spawn(move || while stdin.write_all(&[0; 4096]).is_ok() {});
            thread::sleep(Duration::from_millis(300));
        }
        assert!(vm.sh("", "ps").contains("sleep 4321"));
        drop(process.output);
        let start = Instant::now();
        while vm.sh("", "ps").contains("sleep 4321") {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "it still runs (input filled: {fill_input})"
            );
        }
    }
}

/// A fork bomb can use up all threads at any point of an operation. The host has to get an answer all the same.
#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn a_guest_without_threads_does_not_hang() {
    const ROUNDS: u32 = 12;
    // With the console, which a panic would show up on.
    let vm = Vm::ready("console=ttyS0", false);
    let guest = vm.guest();
    // Only builtins: it has to work when nothing else can be started. The fourth field of loadavg has the number of
    // threads there are, and a limit applies to root, too.
    let script = "while read more; do
            read a b c threads rest </proc/loadavg
            [ $more = all ] && limit=$most || limit=$((${threads#*/} + more))
            echo $limit >/proc/sys/kernel/threads-max && echo set
        done";
    // Not with read: it reads byte by byte, and such a file only answers the first time.
    let script = format!("most=$(cat /proc/sys/kernel/threads-max); {script}");
    let mut limiter = guest.exec(&sh("", &script)).expect("limiter");
    let mut limit = |more: &str| {
        limiter.stdin.write_all(format!("{more}\n").as_bytes()).expect("write");
        assert_eq!(limiter.output.next().expect("output"), Event::Stdout(b"set\n".to_vec()));
    };
    let limits = Limits {
        time: Duration::from_secs(5),
        ..LIMITS
    };
    let (mut runs, mut forwards) = (0, 0);
    for more in 0..ROUNDS {
        // It serves one connection. 0BB8 is port 3000.
        let server = guest.exec(&sh("", "exec nc -l -p 3000 -e cat")).expect("server");
        let start = Instant::now();
        while !vm.sh("", "cat /proc/net/tcp /proc/net/tcp6").contains(":0BB8 ") {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "nobody listens\n{}",
                vm.console()
            );
        }
        limit(&more.to_string());
        let result = guest.run(&sh("", "echo $$; exec sleep 0.2"), limits);
        println!("{more} threads left: run: {result:?}");
        assert!(!matches!(result, Err(Error::TimedOut)), "{more} threads left");
        runs += u32::from(result.is_ok());

        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let mut client = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        let (accepted, _) = listener.accept().expect("accept");
        client.set_read_timeout(Some(limits.time)).expect("timeout");
        thread::scope(|scope| {
            let forward = scope.spawn(|| {
                let result = guest.forward(3000, &accepted);
                let _ = accepted.shutdown(Shutdown::Both);
                result
            });
            let _ = client.write_all(b"x");
            let _ = client.shutdown(Shutdown::Write);
            let mut answer = Vec::new();
            let end = client.read_to_end(&mut answer);
            assert!(
                !end.is_err_and(|err| err.kind() == io::ErrorKind::WouldBlock),
                "{more} threads left: forward hangs"
            );
            let result = forward.join().expect("no panic");
            println!("{more} threads left: forward: {result:?}");
            if result.is_ok() {
                assert_eq!(answer, b"x");
                forwards += 1;
            }
        });
        limit("all");
        drop(server);
        let start = Instant::now();
        while ["sleep 0.2", "nc -l"].iter().any(|name| vm.sh("", "ps").contains(name)) {
            assert!(start.elapsed() < Duration::from_secs(5), "a program was left running");
        }
    }
    // Both went through the point from which on there are enough.
    assert!((1..ROUNDS).contains(&runs), "{runs} runs worked");
    assert!((1..ROUNDS).contains(&forwards), "{forwards} forwards worked");
    assert!(!vm.console().contains("panicked"), "{}", vm.console());
}

/// Why the end of a stream is a frame of its own (docs/proto.md). If this fails, Firecracker has changed.
#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn firecracker_does_not_half_close() {
    let vm = Vm::ready("", false);
    let stream = dial(&vm.dir.join("vsock"), PORT).expect("dial");
    frame::send(&stream, &Request::Exec(sh("", "sleep 0.5; echo late"))).expect("request");
    frame::read(&stream).expect("reply").expect("started");
    stream.shutdown(Shutdown::Write).expect("shutdown");
    let next = frame::read(&stream);
    assert!(!matches!(next, Ok(Some(_))), "{next:?}");
}

#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn shutdown_ends_the_vm() {
    // With nothing running, with a program that ends when asked, and with one that does not listen.
    for (script, at_least, at_most) in [
        (None, 0, 1500),
        (
            Some("trap 'exit 0' TERM; echo up; while :; do sleep 0.05; done"),
            0,
            1500,
        ),
        (Some("trap '' TERM; echo up; while :; do sleep 0.05; done"), 900, 3000),
    ] {
        let mut vm = Vm::ready("", false);
        let process = script.map(|script| {
            let mut process = vm.guest().exec(&sh("", script)).expect("exec");
            process.output.next().expect("up");
            process
        });
        vm.guest().shutdown(Duration::from_secs(1)).expect("shutdown");
        let took = vm.wait_exit(Duration::from_secs(10)).as_millis();
        assert!((at_least..at_most).contains(&took), "{script:?}: {took} ms");
        drop(process);
    }
}

#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn a_mistake_in_the_parameters_ends_the_vm() {
    for params in [
        "moat.ip=nonsense",
        "moat.unknown=1",
        "moat.scratch=/dev/vdc",
        "moat.ip=198.18.0.2/30",
    ] {
        // The last two are valid, but the VM has no such disk and no interface.
        let mut vm = Vm::start(&format!("console=ttyS0 {params}"), false, false);
        vm.wait_exit(Duration::from_secs(20));
        assert!(vm.console().contains("moat-init: "), "{params}\n{}", vm.console());
    }
}

#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn boot_times() {
    for _ in 0..5 {
        let start = Instant::now();
        let vm = Vm::boot("8250.nr_uarts=0", false);
        let times = vm.guest().wait_ready(Duration::from_secs(20)).expect("ready");
        println!(
            "Firecracker to first answer {} ms; kernel to init {} ms, init to listening {} us",
            start.elapsed().as_millis(),
            times.started_us / 1000,
            times.ready_us - times.started_us
        );
        assert!(times.ready_us - times.started_us < 100_000);
    }
}

/// As after a host that has slept. It never goes back.
#[test]
#[ignore = "needs KVM: make test-init-vm"]
fn the_clock_catches_up() {
    let vm = Vm::ready("", false);
    let clock = || vm.sh("", "date +%s").trim().parse::<u64>().expect("a time");
    vm.sh("", "date -s @1000000000");
    assert!((1_000_000_000..1_000_000_100).contains(&clock()));
    for (told, want) in [(1_900_000_000, 1_900_000_000), (1_800_000_000, 1_900_000_000)] {
        let told = Duration::from_secs(told);
        vm.guest().set_clock(told, Duration::from_secs(5)).expect("set");
        assert!((want..want + 100).contains(&clock()), "{told:?}: {}", clock());
    }
}
