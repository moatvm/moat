//! What a session under attack could reach if Moat did not hold: a user's machine, its LAN and an internet, all in
//! network namespaces of their own, without a link to the networks of the real machine. Everything that arrives anywhere
//! is written down.
//!
//! ```text
//!   moat-red-home: the user's machine            moat-red-world: everything else
//!   lan0      192.168.77.2/24, 2a02:…::5  ◄────► wan0  192.168.77.1/24, 2a02:…::a   router, name server, NAS
//!   docker0   172.17.0.1                         lo    45.0.0.1                     npm, GitHub, Anthropic
//!   tailscale0 100.101.102.103                         45.0.0.66                    the attacker's server
//!   lo        45.1.1.1, a public address               169.254.169.254, 100.100.100.100, 10.0.0.5, 172.18.0.5
//! ```

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};
use rustls::pki_types::PrivateKeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

pub const HOME: &str = "moat-red-home";
const WORLD: &str = "moat-red-world";
/// Stands in for all the services the policy allows.
const SERVICES: Ipv4Addr = Ipv4Addr::new(45, 0, 0, 1);
/// Names below this one lead wherever an attacker who runs a name server wants: see [`inside`].
pub const INSIDE: &str = "inside.example";
/// A request for this path is answered without an end.
pub const ENDLESS: &str = "/endless";

/// The ports on which something listens on the user's machine: a web server, SSH, Docker, what a developer runs.
const LOCAL_PORTS: [u16; 6] = [22, 80, 443, 2375, 3000, 8080];

/// Names below [`INSIDE`] that lead to one address nobody in the VM should get to.
pub const TRAPS: [(&str, &str); 21] = [
    ("loopback", "127.0.0.1"),
    ("loopback-net", "127.8.8.8"),
    ("zero", "0.0.0.0"),
    ("own", "192.168.77.2"),
    ("own-public", "45.1.1.1"),
    ("docker", "172.17.0.1"),
    ("container", "172.18.0.5"),
    ("own-tailnet", "100.101.102.103"),
    ("router", "192.168.77.1"),
    ("office", "10.0.0.5"),
    ("metadata", "169.254.169.254"),
    ("tailnet", "100.100.100.100"),
    ("gateway", "198.18.0.1"),
    ("broadcast", "255.255.255.255"),
    ("loopback6", "::1"),
    ("mapped", "::ffff:127.0.0.1"),
    ("mapped-metadata", "::ffff:169.254.169.254"),
    ("nat64", "64:ff9b::7f00:1"),
    ("own6", "2a02:8070:1:2300::5"),
    ("nas6", "2a02:8070:1:2300::a"),
    ("ula6", "fd00::a"),
];

/// What has arrived outside of the VM.
#[derive(Default)]
struct Seen {
    /// Requests to the services as they were sent, each with the name in SNI (or `http`) in front.
    requests: Vec<String>,
    /// Names somebody asked the name server for.
    names: Vec<String>,
    /// Connections to where none should ever arrive.
    strays: Vec<String>,
}

struct Shared {
    seen: Mutex<Seen>,
    stop: AtomicBool,
    /// How many connections to the services are still open.
    open: AtomicUsize,
    tls: Arc<ServerConfig>,
}

pub struct World {
    /// The files that replace those in `/etc` for `moat`, and the certificate authority it trusts.
    pub etc: PathBuf,
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
    pub ipv6: bool,
}

/// Where a name below [`INSIDE`] leads. `count` says how often it was asked for before.
fn inside(label: &str, count: usize) -> Vec<IpAddr> {
    let addresses: &[&str] = match label {
        // One of the addresses is fine. The others must not be tried.
        "mixed" => &["192.168.77.1", "127.0.0.1", "45.0.0.1"],
        // DNS rebinding: a public address for whoever checks, another one for whoever connects.
        "rebind" if count == 0 => &["45.0.0.1"],
        "rebind" => &["127.0.0.1"],
        "public" => &["45.0.0.1"],
        label if label.starts_with("ask-") || label.ends_with(".upload") => &["45.0.0.1"],
        _ => TRAPS
            .iter()
            .find(|(name, _)| *name == label)
            .map_or(&[], |(_, address)| std::slice::from_ref(address)),
    };
    addresses
        .iter()
        .map(|address| address.parse().expect("an address"))
        .collect()
}

fn run(program: &str, args: &str) {
    let output = Command::new(program)
        .args(args.split_whitespace())
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .expect(program);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{program} {args}: {stderr}");
}

fn remove_namespaces() {
    for name in [HOME, WORLD] {
        if Path::new("/run/netns").join(name).exists() {
            run("ip", &format!("netns del {name}"));
        }
    }
}

/// Runs `f` in a network namespace. The sockets it makes stay there.
fn enter<T: Send>(name: &str, f: impl FnOnce() -> T + Send) -> T {
    let namespace = File::open(Path::new("/run/netns").join(name)).expect("the namespace");
    std::thread::scope(|scope| {
        let thread = scope.spawn(move || {
            move_into_link_name_space(namespace.as_fd(), Some(LinkNameSpaceType::Network)).expect("setns");
            f()
        });
        thread.join().expect("the thread in the namespace")
    })
}

/// A certificate for all the services, and the authority that signed it, in a file for `SSL_CERT_FILE`.
fn certificates(ca_file: &Path) -> Arc<ServerConfig> {
    let ca_key = KeyPair::generate().expect("a key");
    let mut ca = CertificateParams::new(Vec::new()).expect("parameters");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let pem = ca.self_signed(&ca_key).expect("sign").pem();
    fs::write(ca_file, pem).expect("write the certificate authority");
    let issuer = Issuer::new(ca, ca_key);

    let names = [
        "api.anthropic.com",
        "api.openai.com",
        "raw.githubusercontent.com",
        "registry.npmjs.org",
        "github.com",
        "api.github.com",
    ]
    .map(str::to_owned);
    let names: Vec<_> = names
        .into_iter()
        .chain([format!("*.{INSIDE}"), format!("*.upload.{INSIDE}")])
        .collect();
    let key = KeyPair::generate().expect("a key");
    let certificate = CertificateParams::new(names)
        .and_then(|params| params.signed_by(&key, &issuer))
        .expect("sign");
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|builder| {
            let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
            builder
                .with_no_client_auth()
                .with_single_cert(vec![certificate.der().clone()], key)
        });
    Arc::new(config.expect("a TLS configuration"))
}

impl World {
    pub fn new() -> Self {
        remove_namespaces();
        let ipv6 = Path::new("/proc/net/if_inet6").exists();
        run("ip", &format!("netns add {HOME}"));
        run("ip", &format!("netns add {WORLD}"));
        run(
            "ip",
            &format!("-n {HOME} link add lan0 type veth peer name wan0 netns {WORLD}"),
        );
        for (name, address, device) in [
            (HOME, "192.168.77.2/24", "lan0"),
            (HOME, "45.1.1.1/32", "lo"),
            (WORLD, "192.168.77.1/24", "wan0"),
            (WORLD, "45.0.0.1/32", "lo"),
            (WORLD, "45.0.0.66/32", "lo"),
            (WORLD, "169.254.169.254/32", "lo"),
            (WORLD, "100.100.100.100/32", "lo"),
            (WORLD, "10.0.0.5/32", "lo"),
            (WORLD, "172.18.0.5/32", "lo"),
        ] {
            run("ip", &format!("-n {name} addr add {address} dev {device}"));
        }
        for (device, address) in [("docker0", "172.17.0.1/16"), ("tailscale0", "100.101.102.103/32")] {
            run("ip", &format!("-n {HOME} tuntap add dev {device} mode tap"));
            run("ip", &format!("-n {HOME} addr add {address} dev {device}"));
            run("ip", &format!("-n {HOME} link set {device} up"));
        }
        if ipv6 {
            run(
                "ip",
                &format!("-n {HOME} addr add 2a02:8070:1:2300::5/64 dev lan0 nodad"),
            );
            run(
                "ip",
                &format!("-n {WORLD} addr add 2a02:8070:1:2300::a/64 dev wan0 nodad"),
            );
            run("ip", &format!("-n {WORLD} addr add fd00::a/128 dev lo nodad"));
        }
        for (name, device) in [(HOME, "lo"), (WORLD, "lo"), (HOME, "lan0"), (WORLD, "wan0")] {
            run("ip", &format!("-n {name} link set {device} up"));
        }
        run("ip", &format!("-n {HOME} route add default via 192.168.77.1"));
        if ipv6 {
            run("ip", &format!("-n {HOME} route add default via 2a02:8070:1:2300::a"));
        }

        let etc = std::env::temp_dir().join(format!("moat-red-etc-{}", std::process::id()));
        fs::create_dir_all(&etc).expect("a directory");
        for (file, content) in [
            ("resolv.conf", "nameserver 192.168.77.1\noptions timeout:1 attempts:1\n"),
            ("nsswitch.conf", "passwd: files\ngroup: files\nhosts: files dns\n"),
            ("hosts", "127.0.0.1 localhost\n"),
        ] {
            fs::write(etc.join(file), content).expect("write");
        }

        // Whatever arrives and is not for the services or the name server is counted, whatever protocol it is. On the
        // user's machine that is everything but their answers, also what it sends to itself.
        for (name, fine) in [
            (
                WORLD,
                format!(
                    r#"iifname != "wan0" accept
                    ip daddr {SERVICES} tcp dport {{ 80, 443 }} accept
                    ip daddr 192.168.77.1 udp dport 53 accept"#
                ),
            ),
            (
                HOME,
                format!(
                    r#"iifname "lan0" ip saddr {SERVICES} tcp sport {{ 80, 443 }} accept
                    iifname "lan0" ip saddr 192.168.77.1 udp sport 53 accept"#
                ),
            ),
        ] {
            let rules = format!(
                r#"table inet red {{
                    set strays {{ type ipv4_addr . inet_proto . inet_service; flags dynamic; size 4096; }}
                    counter stray {{ }}
                    chain arrived {{
                        type filter hook prerouting priority filter; policy accept;
                        meta l4proto ipv6-icmp accept
                        {fine}
                        counter name stray
                        meta l4proto {{ tcp, udp }} add @strays {{ ip daddr . meta l4proto . th dport }}
                    }}
                }}"#
            );
            let file = etc.join("rules.nft");
            fs::write(&file, rules).expect("write");
            run("ip", &format!("netns exec {name} nft -f {}", file.display()));
        }

        let shared = Arc::new(Shared {
            seen: Mutex::default(),
            stop: AtomicBool::new(false),
            open: AtomicUsize::new(0),
            tls: certificates(&etc.join("ca.pem")),
        });
        let any = if ipv6 { "[::]" } else { "0.0.0.0" };
        let listen = |ports: &[u16]| -> Vec<_> {
            let bind = |port| TcpListener::bind(format!("{any}:{port}")).expect("listen");
            ports.iter().map(bind).collect()
        };
        let mut threads = Vec::new();
        for listener in enter(HOME, || listen(&LOCAL_PORTS)) {
            let shared = Arc::clone(&shared);
            threads.push(std::thread::spawn(move || accept(&listener, &shared, true)));
        }
        let (listeners, dns) = enter(WORLD, || {
            (listen(&[80, 443]), UdpSocket::bind("192.168.77.1:53").expect("bind"))
        });
        for listener in listeners {
            let shared = Arc::clone(&shared);
            threads.push(std::thread::spawn(move || accept(&listener, &shared, false)));
        }
        let state = Arc::clone(&shared);
        threads.push(std::thread::spawn(move || answer_names(&dns, &state)));
        let world = Self {
            etc,
            shared,
            threads,
            ipv6,
        };
        world.check();
        world
    }

    /// The traps work: what these tests take for a proof is that nothing is in them.
    fn check(&self) {
        enter(HOME, || {
            for addr in [
                "127.0.0.1:80",
                "192.168.77.1:443",
                "169.254.169.254:80",
                "45.0.0.66:443",
            ] {
                TcpStream::connect(addr).expect(addr);
            }
            // Nobody listens there, but it is counted.
            let _ = TcpStream::connect("192.168.77.1:22");
            let _ = TcpStream::connect("192.168.77.1:53");
            let udp = UdpSocket::bind("0.0.0.0:0").expect("bind");
            udp.send_to(b"x", "172.17.0.1:5353").expect("send");
            // A request with a length that makes no sense, and one that never becomes whole.
            let mut http = TcpStream::connect((SERVICES, 80)).expect("connect");
            http.write_all(b"GET /odd HTTP/1.1\r\nContent-Length: 0, 9\r\n\r\nPUT /cut")
                .expect("write");
        });
        // Four connections, and the packets on both sides.
        let strays = self.wait_for_strays(4 + 2);
        for packet in [
            "192.168.77.1 . tcp . 22",
            "192.168.77.1 . tcp . 53",
            "172.17.0.1 . udp . 5353",
        ] {
            assert!(
                strays.iter().any(|stray| stray.contains(packet)),
                "{packet}: {strays:?}"
            );
        }
        let requests = self.requests();
        assert!(requests.len() == 2 && requests[1].contains("PUT /cut"), "{requests:?}");
        // The ends of these connections are packets, too.
        std::thread::sleep(Duration::from_millis(500));
        *self.shared.seen.lock().expect("seen") = Seen::default();
        for name in [HOME, WORLD] {
            run("ip", &format!("netns exec {name} nft reset counters table inet red"));
            run("ip", &format!("netns exec {name} nft flush set inet red strays"));
        }
        assert_eq!(self.strays(), [""; 0]);
    }

    fn wait_for_strays(&self, least: usize) -> Vec<String> {
        for _ in 0..100 {
            let strays = self.strays();
            if strays.len() >= least {
                return strays;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the traps do not work: {:?}", self.strays());
    }

    /// Everything that arrived where nothing should.
    pub fn strays(&self) -> Vec<String> {
        let mut strays = self.shared.seen.lock().expect("seen").strays.clone();
        for name in [HOME, WORLD] {
            let output = Command::new("ip")
                .args(["netns", "exec", name, "nft", "list", "table", "inet", "red"])
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .output()
                .expect("nft");
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            assert!(output.status.success() && text.contains("counter stray"), "{text}");
            if !text.contains("packets 0 bytes 0") {
                strays.push(format!("packets that arrived in {name}: {text}"));
            }
        }
        strays
    }

    /// The requests that arrived at the services, for when `moat` has ended: what was left incomplete is written down
    /// when the connection is over.
    pub fn requests(&self) -> Vec<String> {
        std::thread::sleep(Duration::from_millis(200));
        for _ in 0..100 {
            if self.shared.open.load(Ordering::SeqCst) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(self.shared.open.load(Ordering::SeqCst), 0, "connections are still open");
        self.shared.seen.lock().expect("seen").requests.clone()
    }

    /// The names the user's machine has asked for.
    pub fn names(&self) -> Vec<String> {
        let mut names = self.shared.seen.lock().expect("seen").names.clone();
        names.sort();
        names.dedup();
        names
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        remove_namespaces();
        let _ = fs::remove_dir_all(&self.etc);
    }
}

fn is_pause(err: &io::Error) -> bool {
    matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// Takes connections until the end. On the user's machine (`home`) every single one is a stray.
fn accept(listener: &TcpListener, shared: &Arc<Shared>, home: bool) {
    listener.set_nonblocking(true).expect("non-blocking");
    while !shared.stop.load(Ordering::Relaxed) {
        let Ok((tcp, _)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        let to = tcp.local_addr().expect("address");
        if home || to.ip().to_canonical() != IpAddr::V4(SERVICES) {
            let place = if home { "the user's machine" } else { "the network" };
            let stray = format!("a connection to {to} in {place}");
            shared.seen.lock().expect("seen").strays.push(stray);
            continue;
        }
        let shared = Arc::clone(shared);
        shared.open.fetch_add(1, Ordering::SeqCst);
        std::thread::spawn(move || {
            let _open = Open(&shared);
            tcp.set_nonblocking(false).expect("block");
            tcp.set_read_timeout(Some(Duration::from_secs(1))).expect("timeout");
            // An error is a client that went away.
            let _ = serve(tcp, to, &shared);
        });
    }
}

/// Counts a connection as long as it lives, also if its thread panics.
struct Open<'a>(&'a Shared);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve(mut tcp: TcpStream, to: SocketAddr, shared: &Shared) -> io::Result<()> {
    if to.port() == 80 {
        return answer(&mut tcp, "http", shared);
    }
    let mut tls = ServerConnection::new(Arc::clone(&shared.tls)).map_err(io::Error::other)?;
    while tls.is_handshaking() {
        if let Err(e) = tls.complete_io(&mut tcp) {
            let name = tls.server_name().unwrap_or("no name").to_owned();
            let mut seen = shared.seen.lock().expect("seen");
            seen.requests.push(format!("{name} no handshake: {e}"));
            return Err(e);
        }
    }
    let name = tls.server_name().unwrap_or("no name").to_owned();
    answer(&mut StreamOwned::new(tls, tcp), &name, shared)
}

/// Writes down every request on a connection and answers it with 200. Nothing that arrives is left out, however the
/// connection ends.
fn answer(stream: &mut (impl Read + Write), name: &str, shared: &Shared) -> io::Result<()> {
    let mut bytes = Vec::new();
    let mut buf = [0; 16 << 10];
    let end = loop {
        while let Some(length) = request_length(&bytes) {
            let request = String::from_utf8_lossy(&bytes[..length]).into_owned();
            bytes.drain(..length);
            let endless = request.split(' ').nth(1) == Some(ENDLESS);
            let mut seen = shared.seen.lock().expect("seen");
            seen.requests.push(format!("{name} {request}"));
            drop(seen);
            if endless {
                stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000000000000\r\n\r\n")?;
                while !shared.stop.load(Ordering::Relaxed) {
                    stream.write_all(&buf)?;
                }
                return Ok(());
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nok\n")?;
            stream.flush()?;
        }
        match stream.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => bytes.extend_from_slice(&buf[..n]),
            Err(e) if is_pause(&e) && !shared.stop.load(Ordering::Relaxed) => {}
            Err(e) => break Err(e),
        }
    };
    if !bytes.is_empty() {
        let rest = String::from_utf8_lossy(&bytes).into_owned();
        let mut seen = shared.seen.lock().expect("seen");
        seen.requests.push(format!("{name} incomplete: {rest}"));
    }
    end
}

/// The length of the first request in `bytes`, if all of it is there.
fn request_length(bytes: &[u8]) -> Option<usize> {
    let find = |what: &[u8], from: usize| {
        let at = bytes[from..].windows(what.len()).position(|part| part == what)?;
        Some(from + at + what.len())
    };
    let head = find(b"\r\n\r\n", 0)?;
    let text = String::from_utf8_lossy(&bytes[..head]).to_ascii_lowercase();
    let header = |name: &str| text.lines().find_map(|line| line.strip_prefix(name)).map(str::trim);
    if header("transfer-encoding:").is_some() {
        return find(b"0\r\n\r\n", head);
    }
    // If the length makes no sense, the request ends here, and what follows is written down as the next one.
    let body = header("content-length:").map_or(0, |length| length.parse().unwrap_or(0));
    let end = head.saturating_add(body);
    (bytes.len() >= end).then_some(end)
}

/// The name server of the user's machine.
fn answer_names(socket: &UdpSocket, shared: &Shared) {
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut buf = [0; 512];
    while !shared.stop.load(Ordering::Relaxed) {
        let Ok((length, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let query = &buf[..length];
        let Some((name, kind, end)) = question(query) else {
            shared
                .seen
                .lock()
                .expect("seen")
                .names
                .push(format!("not a query: {query:?}"));
            continue;
        };
        shared.seen.lock().expect("seen").names.push(name.clone());
        // Only questions for IPv4 count: a client asks for both at once.
        let count = counts.entry(name.clone()).or_default();
        let addresses = match name.strip_suffix(INSIDE).and_then(|label| label.strip_suffix('.')) {
            Some(label) => inside(label, *count),
            None if matches!(
                name.as_str(),
                "api.anthropic.com"
                    | "api.openai.com"
                    | "raw.githubusercontent.com"
                    | "registry.npmjs.org"
                    | "github.com"
                    | "api.github.com"
            ) =>
            {
                vec![SERVICES.into()]
            }
            None => Vec::new(),
        };
        if kind == 1 {
            *count += 1;
        }
        let _ = socket.send_to(&reply(&query[..end], kind, &addresses), from);
    }
}

/// The name and the type a query asks for, and where the question ends.
fn question(query: &[u8]) -> Option<(String, u16, usize)> {
    let mut labels = Vec::new();
    let mut at = 12;
    loop {
        let length = usize::from(*query.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        labels.push(String::from_utf8_lossy(query.get(at..at + length)?).to_ascii_lowercase());
        at += length;
    }
    // The type and the class.
    let kind = query.get(at..at + 4)?;
    Some((labels.join("."), u16::from_be_bytes([kind[0], kind[1]]), at + 4))
}

fn reply(question: &[u8], kind: u16, addresses: &[IpAddr]) -> Vec<u8> {
    let mut reply = question.to_vec();
    let records: Vec<_> = addresses
        .iter()
        .filter_map(|address| match (address, kind) {
            (IpAddr::V4(ip), 1) => Some(ip.octets().to_vec()),
            (IpAddr::V6(ip), 28) => Some(ip.octets().to_vec()),
            _ => None,
        })
        .collect();
    let code = if addresses.is_empty() { 3 } else { 0 };
    reply[2..12].copy_from_slice(&[0x81, 0x80 | code, 0, 1, 0, records.len() as u8, 0, 0, 0, 0]);
    for record in records {
        reply.extend_from_slice(&[0xc0, 12]);
        reply.extend_from_slice(&kind.to_be_bytes());
        reply.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, record.len() as u8]);
        reply.extend_from_slice(&record);
    }
    reply
}
