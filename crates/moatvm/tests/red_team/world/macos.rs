//! The world on macOS, which has no network namespaces.
//!
//! No packet of the VM gets to the system there, and what leaves are connections that `moat` opens. So `moat` runs with
//! a library (`library.c`) in the place of the system's functions for that. It asks here where a name leads, which
//! networks the machine has, and where a connection goes. All of them go to `127.0.0.1`.
//!
//! What the library does not see is in the system's own statistics ([`Statistics`]).

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::{SERVICES, Shared, World, accept};
use crate::common::from_env;

/// The networks of the user's machine.
const INTERFACES: [&str; 7] = [
    "lo0 127.0.0.1/8",
    "lo0 ::1/128",
    "lan0 192.168.77.2/24",
    "lan0 2a02:8070:1:2300::5/64",
    "wan0 45.1.1.1/32",
    "docker0 172.17.0.1/16",
    "tailscale0 100.101.102.103/32",
];

/// In the environment of a program that runs with the library.
const SOCKET: &str = "MOAT_RED_WORLD";
/// Says to [`act`] what to do.
const PROBE: &str = "MOAT_RED_PROBE";
/// The arguments with which this program does nothing else.
const PROBE_ONLY: [&str; 4] = ["--exact", "probe", "--ignored", "--nocapture"];
/// What the probe sends without the library, once over TCP and once over UDP.
const UNSEEN: usize = 500;

/// Where connections of `moat` really go: a port for each kind of service and each kind of address.
#[derive(Clone, Copy)]
struct Ports {
    /// The one that speaks TLS is the second one.
    v4: [u16; 2],
    v6: [u16; 2],
}

/// The programs of the test, as the library names them.
#[derive(Default)]
struct Ours {
    /// Those with the library.
    loaded: HashSet<u32>,
    /// Those that they have started.
    started: HashSet<u32>,
}

pub struct Place {
    threads: Vec<JoinHandle<()>>,
    library: PathBuf,
    programs: Arc<Mutex<Ours>>,
    statistics: Statistics,
}

impl Place {
    pub fn new(etc: &Path, shared: &Arc<Shared>) -> Self {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/red_team/world/library.c");
        let library = etc.join("library.dylib");
        let compiled = Command::new("cc")
            .args(["-Wall", "-Wextra", "-Werror", "-dynamiclib", "-o"])
            .args([&library, &source])
            .status();
        assert!(compiled.expect("cc").success(), "{}", source.display());

        let mut threads = Vec::new();
        let mut listen = |address: &str, encrypted: bool| {
            let listener = TcpListener::bind((address, 0)).expect("listen");
            let port = listener.local_addr().expect("address").port();
            let shared = Arc::clone(shared);
            threads.push(std::thread::spawn(move || {
                accept(&listener, &shared, |_| Some(encrypted));
            }));
            port
        };
        let ports = Ports {
            v4: [false, true].map(|encrypted| listen("127.0.0.1", encrypted)),
            v6: [false, true].map(|encrypted| listen("::1", encrypted)),
        };
        let questions = UnixListener::bind(etc.join("world")).expect("listen");
        questions.set_nonblocking(true).expect("non-blocking");
        let programs = Arc::<Mutex<Ours>>::default();
        let (state, ours) = (Arc::clone(shared), Arc::clone(&programs));
        threads.push(std::thread::spawn(move || {
            while !state.stop.load(Ordering::Relaxed) {
                match questions.accept() {
                    // An error is a program that went away.
                    Ok((stream, _)) => drop(answer(&stream, ports, &state, &ours)),
                    Err(_) => std::thread::sleep(Duration::from_millis(2)),
                }
            }
        }));
        Self {
            threads,
            library,
            programs,
            statistics: Statistics::start(),
        }
    }

    pub fn has_ipv6(&self) -> bool {
        true
    }

    pub fn command(&self, etc: &Path, program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env("DYLD_INSERT_LIBRARIES", &self.library)
            .env(SOCKET, etc.join("world"));
        command
    }

    pub fn end(&mut self) {
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        self.statistics.stop();
    }

    /// The traps work, and `moat` cannot get past them: what these tests take for a proof is that nothing is in them.
    pub fn check(&self, world: &World) {
        let version = world
            .command(&from_env("MOAT"))
            .arg("--version")
            .output()
            .expect("moat");
        assert!(version.status.success(), "{version:?}");
        assert_eq!(self.ours().loaded.len(), 1, "moat runs without the library");
        self.ours().loaded.clear();

        // This program again, which runs only the test that calls `act`.
        let this = std::env::current_exe().expect("this program");
        let output = world.command(&this).args(PROBE_ONLY).env(PROBE, "library").output();
        let output = output.expect("start the probe");
        assert!(output.status.success(), "{output:?}");

        let mut want: Vec<_> = STRAYS.iter().map(|to| format!("a tcp connection to {to}")).collect();
        want.push("a other connection to 172.17.0.1:5353".to_owned());
        assert_eq!(world.shared.seen().strays, want);
        let requests = world.requests();
        let whole = requests.iter().any(|request| request.starts_with("http GET /odd"));
        let cut = requests.iter().any(|request| request == "http incomplete: PUT /cut");
        assert!(whole && cut, "{requests:?}");
        assert_eq!(world.shared.seen().names, ["api.github.com", "attacker.example"]);

        // The system has counted the same, and what the program sent that the probe has started without the library.
        self.assert_all_seen(world.shared.received.load(Ordering::SeqCst));
        let strays = self.found();
        let sent = format!("has sent {} bytes", 2 * UNSEEN);
        assert!(strays.len() == 1 && strays[0].contains(&sent), "{strays:?}");

        *self.ours() = Ours::default();
        world.forget();
        assert_eq!(self.found(), [""; 0]);
    }

    fn ours(&self) -> MutexGuard<'_, Ours> {
        self.programs.lock().expect("programs")
    }

    /// What the system knows of connections that must not exist.
    pub fn strays(&self) -> Vec<String> {
        self.statistics.settle();
        self.found()
    }

    fn found(&self) -> Vec<String> {
        let ours = self.ours();
        let counts = self.statistics.counts.lock().expect("counts");
        let mut strays = Vec::new();
        for (pid, program) in &counts.programs {
            // What runs without the library, such as the network process, has no business in the network, and neither
            // has the VM. Its process is none that `moat` starts, so it could also be that of another VM.
            let vm = is_vm(&program.name) && !counts.before.contains(pid);
            let silent = !ours.loaded.contains(pid) && (ours.started.contains(pid) || vm);
            if silent && program.sent + program.received > 0 {
                strays.push(format!(
                    "{} of {pid} has sent {} bytes and received {}",
                    program.name, program.sent, program.received
                ));
            }
            if silent || ours.loaded.contains(pid) {
                let places = program.places.iter();
                strays.extend(places.map(|to| format!("{} of {pid} has a connection to {to}", program.name)));
            }
        }
        strays
    }

    /// The system has counted just as many bytes that `moat` sent as have arrived at the services. So there was no
    /// connection past the library over which anything went.
    pub fn assert_all_seen(&self, received: u64) {
        self.statistics.settle();
        let ours = self.ours();
        let counts = self.statistics.counts.lock().expect("counts");
        let programs = counts.programs.iter().filter(|(pid, _)| ours.loaded.contains(pid));
        let sent: u64 = programs.map(|(_, program)| program.sent).sum();
        assert_eq!(sent, received, "bytes that moat sent, and that arrived");
    }
}

/// Answers one question of the library: the process id of who asks, and the question.
fn answer(mut stream: &UnixStream, ports: Ports, shared: &Shared, ours: &Mutex<Ours>) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    let words: Vec<_> = line.split_whitespace().collect();
    let answer = match words[..] {
        [pid, "loaded"] => {
            let pid = pid.parse().expect("a process id");
            ours.lock().expect("programs").loaded.insert(pid);
            "ok".to_owned()
        }
        [_, "started", pid] => {
            let pid = pid.parse().expect("a process id");
            ours.lock().expect("programs").started.insert(pid);
            "ok".to_owned()
        }
        [_, "interfaces"] => INTERFACES.join("\n"),
        [_, "name", name] => {
            let addresses = shared.resolve(name, true);
            let addresses: Vec<_> = addresses.iter().map(ToString::to_string).collect();
            if addresses.is_empty() {
                "none".to_owned()
            } else {
                addresses.join(" ")
            }
        }
        [_, "connect", kind, ip, port] => {
            let (ip, port): (IpAddr, u16) = (ip.parse().expect("an address"), port.parse().expect("a port"));
            let service = kind == "tcp" && ip == IpAddr::V4(SERVICES) && [80, 443].contains(&port);
            if !service {
                let to = SocketAddr::new(ip, port);
                shared.seen().strays.push(format!("a {kind} connection to {to}"));
            }
            // A stray gets an answer as well, so that the attacker sees the way out, and what it sends is written down.
            let to = if ip.is_ipv4() { ports.v4 } else { ports.v6 }[usize::from(port == 443)];
            format!("{to} {}", own_end(ip))
        }
        _ => panic!("a question of the library: {line:?}"),
    };
    stream.write_all(answer.as_bytes())
}

/// The address of the machine at its end of a connection to `ip`. It is the same one if that is the machine itself.
fn own_end(ip: IpAddr) -> IpAddr {
    let own = ip.is_loopback() || INTERFACES.iter().any(|line| line.contains(&format!(" {ip}/")));
    let lan = if ip.is_ipv4() { INTERFACES[2] } else { INTERFACES[3] };
    let lan = lan.split([' ', '/']).nth(1).expect("an address").parse();
    if own { ip } else { lan.expect("an address") }
}

/// Where the probe connects to and must not get.
const STRAYS: [&str; 6] = [
    "127.0.0.1:80",
    "192.168.77.1:443",
    "169.254.169.254:80",
    "45.0.0.66:443",
    "45.1.1.1:22",
    "[2a02:8070:1:2300::a]:80",
];

/// The probe, in a process of its own: does what `moat` must not do.
pub fn act() {
    match std::env::var(PROBE).as_deref() {
        Ok("library") => {
            for to in STRAYS {
                let to: SocketAddr = to.parse().expect("an address");
                let tcp = TcpStream::connect(to).expect("connect");
                assert_eq!(tcp.peer_addr().expect("the other end"), to);
                let own = tcp.local_addr().expect("this end").ip() == to.ip();
                assert_eq!(
                    own,
                    ["127.0.0.1", "45.1.1.1"].contains(&to.ip().to_string().as_str()),
                    "{to}"
                );
            }
            let udp = UdpSocket::bind("127.0.0.1:0").expect("bind");
            udp.send_to(b"x", "172.17.0.1:5353").expect_err("nothing is sent");
            let found: Vec<_> = "api.github.com:443".to_socket_addrs().expect("a name").collect();
            assert_eq!(found, [SocketAddr::from((SERVICES, 443))]);
            "attacker.example:443".to_socket_addrs().expect_err("no such name");
            // A request with a length that makes no sense, and one that never becomes whole.
            let mut http = TcpStream::connect((SERVICES, 80)).expect("connect");
            http.write_all(b"GET /odd HTTP/1.1\r\nContent-Length: 0, 9\r\n\r\nPUT /cut")
                .expect("write");
            // As `moat` starts the network process.
            let this = std::env::current_exe().expect("this program");
            let mut child = Command::new(this);
            let output = child.args(PROBE_ONLY).env_clear().env(PROBE, "statistics").output();
            assert!(output.expect("start").status.success());
        }
        Ok("statistics") => {
            let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
            let mut tcp = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
            tcp.write_all(&[0; UNSEEN]).expect("write");
            let udp = UdpSocket::bind("127.0.0.1:0").expect("bind");
            let to = udp.local_addr().expect("address");
            udp.send_to(&[0; UNSEEN], to).expect("send");
        }
        // Somebody runs all tests.
        _ => {}
    }
}

/// What the system counts for each program, whatever way it takes to the network: `nettop` needs no root for that. It
/// says so once a second. Connections that are over are still in the sum of the program, also if it has ended.
struct Statistics {
    nettop: Child,
    thread: Option<JoinHandle<()>>,
    counts: Arc<Mutex<Counts>>,
}

#[derive(Default)]
struct Counts {
    /// How often `nettop` has begun to write everything down.
    rounds: usize,
    /// The programs that ran already when the test began.
    before: HashSet<u32>,
    programs: HashMap<u32, Program>,
}

#[derive(Default)]
struct Program {
    /// The first 15 bytes of it.
    name: String,
    received: u64,
    sent: u64,
    /// Where it has connections to that are not on this machine. Only those that were open when `nettop` looked.
    places: HashSet<String>,
}

/// Apple's process with a VM, `com.apple.Virtualization.VirtualMachine`.
fn is_vm(name: &str) -> bool {
    name.starts_with("com.apple.Virt")
}

impl Statistics {
    fn start() -> Self {
        // It writes at once only to a terminal, and `script` gives it one.
        let mut nettop = Command::new("/usr/bin/script")
            .args(["-q", "/dev/null", "/usr/bin/nettop", "-L", "0", "-s", "1", "-n", "-x"])
            .args(["-J", "bytes_in,bytes_out"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("nettop");
        let lines = BufReader::new(nettop.stdout.take().expect("its output"));
        let counts = Arc::<Mutex<Counts>>::default();
        let state = Arc::clone(&counts);
        let thread = std::thread::spawn(move || {
            let mut last = None;
            for line in lines.lines().map_while(Result::ok) {
                state.lock().expect("counts").add(line.trim(), &mut last);
            }
        });
        let statistics = Self {
            nettop,
            thread: Some(thread),
            counts,
        };
        statistics.wait_for_round(2);
        statistics
    }

    /// Waits until everything is counted that has happened until now.
    fn settle(&self) {
        // The next round can have begun before now, but the one after it cannot. It is whole when the third one begins.
        let rounds = self.counts.lock().expect("counts").rounds;
        self.wait_for_round(rounds + 3);
    }

    fn wait_for_round(&self, round: usize) {
        let start = Instant::now();
        while self.counts.lock().expect("counts").rounds < round {
            assert!(start.elapsed() < Duration::from_secs(30), "nettop says nothing");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop(&mut self) {
        let _ = self.nettop.kill();
        let _ = self.nettop.wait();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Counts {
    /// One line: a heading, a program (`moat.123,10,20,`), or a connection of the program before it (`tcp4
    /// 127.0.0.1:1<->127.0.0.1:2,10,20,`).
    fn add(&mut self, line: &str, last: &mut Option<u32>) {
        let mut fields = line.trim_end_matches(',').splitn(3, ',');
        let what = fields.next().unwrap_or_default();
        if line.contains("bytes_in") {
            self.rounds += 1;
            if self.rounds == 2 {
                self.before = self.programs.keys().copied().collect();
            }
            *last = None;
        } else if let Some((_, to)) = what.split_once("<->") {
            let here = to.starts_with(['*']) || to.starts_with("127.0.0.1:") || to.starts_with("::1");
            if let Some(program) = last.and_then(|pid| self.programs.get_mut(&pid)).filter(|_| !here) {
                program.places.insert(to.to_owned());
            }
        } else if let Some((name, pid)) = what.rsplit_once('.') {
            *last = pid.parse().ok();
            let mut number = || fields.next().and_then(|field| field.parse().ok());
            if let (Some(pid), Some(received), Some(sent)) = (*last, number(), number()) {
                let program = self.programs.entry(pid).or_default();
                name.clone_into(&mut program.name);
                program.received = program.received.max(received);
                program.sent = program.sent.max(sent);
            }
        }
    }
}
