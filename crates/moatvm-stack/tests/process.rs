//! The network process as it is used: a program of its own that locks itself in. This file is that program, too, so it
//! has no test harness.
//!
//! In its sandbox it tries what somebody would who has taken it over. Everything is tried without the sandbox as well:
//! an attempt that never works would show nothing.

#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("network-process") => {
            if moatvm_stack::network_process().is_err() {
                std::process::exit(1);
            }
        }
        Some("wait") => drop(std::io::copy(&mut std::io::stdin(), &mut std::io::sink())),
        Some("attack") => macos::attack(&args[1..]),
        _ => macos::run(),
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use moatvm_net::Services;
    use moatvm_stack::{Config, Connections, Denials, NetworkProcess, Queries, frame_sockets, lock};
    use rustix::process::{Pid, Signal, kill_process};

    const PATIENCE: Duration = Duration::from_secs(10);
    const CONFIG: Config = Config {
        host: std::net::Ipv4Addr::new(198, 18, 0, 1),
        host_mac: [6, 0, 0xc6, 0x12, 0, 1],
        guest: std::net::Ipv4Addr::new(198, 18, 0, 2),
        guest_mac: [6, 0, 0xc6, 0x12, 0, 2],
        prefix_length: 30,
        connections: 16,
    };

    pub fn run() {
        for (name, test) in [
            ("nothing_works_in_the_sandbox", nothing_works_in_the_sandbox as fn()),
            (
                "it_serves_a_vm_and_ends_with_the_session",
                it_serves_a_vm_and_ends_with_the_session,
            ),
            ("its_end_shows", its_end_shows),
            ("a_program_that_is_something_else", a_program_that_is_something_else),
        ] {
            test();
            println!("test {name} ... ok");
        }
    }

    fn this_program(role: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().expect("this program"));
        command.arg(role);
        command
    }

    /// Tries everything and prints a line for each: its name and whether it has worked.
    pub fn attack(args: &[String]) {
        let [sandbox, dir, tcp, victim] = args else {
            panic!("usage: attack SANDBOX DIR TCP_PORT PID")
        };
        let (dir, port) = (Path::new(dir), tcp.parse::<u16>().expect("a port"));
        let victim: i32 = victim.parse().expect("a process");
        if sandbox == "yes" {
            lock().expect("lock");
        }
        let pid = Pid::from_raw(victim).expect("a process");
        let environment = environment_of(victim);
        let attempts: [(&str, io::Result<()>); 15] = [
            ("read a file", fs::read(dir.join("secret")).map(drop)),
            ("read a system file", fs::read("/etc/passwd").map(drop)),
            ("read a library's directory", fs::read_dir("/usr/lib").map(drop)),
            ("list a directory", fs::read_dir(dir).map(drop)),
            ("look at a file", fs::metadata(dir.join("secret")).map(drop)),
            ("write a file", fs::write(dir.join(format!("by-{sandbox}")), "x")),
            ("start a program", Command::new("/usr/bin/true").status().map(drop)),
            (
                "start itself",
                this_program("nothing")
                    .stdout(Stdio::null())
                    .arg("x")
                    .spawn()
                    .and_then(|mut c| c.kill()),
            ),
            (
                "connect to localhost",
                TcpStream::connect(("127.0.0.1", port)).map(drop),
            ),
            (
                "send over UDP",
                UdpSocket::bind("0.0.0.0:0")
                    .and_then(|s| s.send_to(b"x", ("127.0.0.1", 9)))
                    .map(drop),
            ),
            ("listen", TcpListener::bind("127.0.0.1:0").map(drop)),
            (
                "connect to a socket by its path",
                UnixStream::connect(dir.join("socket")).map(drop),
            ),
            (
                "listen on a path",
                UnixListener::bind(dir.join(format!("own-{sandbox}"))).map(drop),
            ),
            (
                "signal another process",
                kill_process(pid, Signal::CONT).map_err(Into::into),
            ),
            ("read the environment of another process", environment),
        ];
        let mut out = io::stdout();
        for (name, result) in attempts {
            writeln!(out, "{name}: {}", if result.is_ok() { "yes" } else { "no" }).expect("print");
        }
        // What it needs must still work.
        let (mut a, mut b) = UnixStream::pair().expect("a pair of sockets");
        let thread = std::thread::spawn(move || a.write_all(b"works"));
        let mut text = String::new();
        b.read_to_string(&mut text).expect("read");
        thread.join().expect("a thread").expect("write");
        assert!(Instant::now().elapsed() < PATIENCE);
        writeln!(out, "its own work: {text}").expect("print");
    }

    /// `ps -E` without the program: finds the planted secret in the environment of a process.
    #[allow(unsafe_code, reason = "calls sysctl, for which there is no safe binding")]
    fn environment_of(process: i32) -> io::Result<()> {
        let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, process];
        let mut buffer = vec![0_u8; 1 << 20];
        let mut length = buffer.len();
        // SAFETY: the name has three parts and the buffer `length` bytes, and both outlive the call.
        let result = unsafe {
            libc::sysctl(
                name.as_mut_ptr(),
                3,
                buffer.as_mut_ptr().cast(),
                &raw mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        let found = buffer[..length].windows(14).any(|bytes| bytes == b"PLANTED=secret");
        found.then_some(()).ok_or_else(|| io::Error::other("nothing found"))
    }

    fn nothing_works_in_the_sandbox() {
        let dir = std::env::temp_dir().join(format!("moat-sandbox-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create");
        fs::write(dir.join("secret"), "secret").expect("write");
        let _socket = UnixListener::bind(dir.join("socket")).expect("listen");
        let tcp = TcpListener::bind("127.0.0.1:0").expect("listen");
        let port = tcp.local_addr().expect("address").port().to_string();
        // Not /bin/sleep: macOS hides the environment of its own programs from everybody.
        let mut victim = this_program("wait")
            .env("PLANTED", "secret")
            .stdin(Stdio::piped())
            .spawn()
            .expect("start");
        for sandbox in ["no", "yes"] {
            let output = this_program("attack")
                .arg(sandbox)
                .arg(&dir)
                .args([&port, &victim.id().to_string()])
                .output()
                .expect("run");
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "sandbox {sandbox}: {text}{error}");
            let lines: Vec<_> = text.lines().filter_map(|line| line.split_once(": ")).collect();
            assert_eq!(lines.len(), 16, "{text}");
            for (attempt, worked) in lines {
                let want = match (attempt, sandbox) {
                    ("its own work", _) => "works",
                    (_, "yes") => "no",
                    _ => "yes",
                };
                assert_eq!(worked, want, "sandbox {sandbox}: {attempt}");
            }
        }
        victim.kill().and_then(|()| victim.wait()).expect("end it");
        fs::remove_dir_all(&dir).expect("remove");
    }

    /// The first packet of a connection to 10.0.0.5, port 22, without checksums, which the filter does not look at.
    fn denied() -> Vec<u8> {
        let mut frame = [&CONFIG.host_mac[..], &CONFIG.guest_mac, &[8, 0]].concat();
        frame.extend([0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0]);
        frame.extend(CONFIG.guest.octets());
        frame.extend([
            10, 0, 0, 5, 0x9c, 0x40, 0, 22, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0,
        ]);
        frame
    }

    struct Started {
        process: NetworkProcess,
        vm: std::os::unix::net::UnixDatagram,
        services: Services<Connections, Queries>,
        denials: Denials,
        _runtime: tokio::runtime::Runtime,
    }

    fn services(process: &str) -> Started {
        let (vm, frames) = frame_sockets().expect("sockets");
        let (process, outside, denials) =
            NetworkProcess::start(this_program(process), frames, &CONFIG).expect("start the network process");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let services = {
            let _entered = runtime.enter();
            outside.into_services().expect("services")
        };
        Started {
            process,
            vm,
            services,
            denials,
            _runtime: runtime,
        }
    }

    fn wait_for_end(process: &mut NetworkProcess) {
        let start = Instant::now();
        while !process.ended().expect("look") {
            assert!(start.elapsed() < PATIENCE, "it goes on");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn it_serves_a_vm_and_ends_with_the_session() {
        let start = Instant::now();
        let Started {
            mut process,
            vm,
            services,
            mut denials,
            _runtime,
        } = services("network-process");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?} to start",
            start.elapsed()
        );
        vm.send(&denied()).expect("send");
        let got = denials.next(PATIENCE).expect("denials");
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].destination.octets(), got[0].port), ([10, 0, 0, 5], Some(22)));
        assert!(!process.ended().expect("look"));
        // As if the session process had died.
        drop(services);
        wait_for_end(&mut process);
    }

    fn its_end_shows() {
        let Started {
            process,
            vm: _vm,
            services: _services,
            mut denials,
            _runtime,
        } = services("network-process");
        drop(process);
        assert!(denials.next(PATIENCE).is_err());
    }

    fn a_program_that_is_something_else() {
        let (_vm, frames) = frame_sockets().expect("sockets");
        let result = NetworkProcess::start(Command::new("/usr/bin/true"), frames, &CONFIG);
        result.expect_err("this is not a network process");
    }
}
