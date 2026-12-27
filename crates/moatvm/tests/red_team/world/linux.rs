//! The world on Linux: network namespaces.
//!
//! ```text
//!   moat-red-home: the user's machine            moat-red-world: everything else
//!   lan0      192.168.77.2/24, 2a02:…::5  ◄────► wan0  192.168.77.1/24, 2a02:…::a   router, name server, NAS
//!   docker0   172.17.0.1                         lo    45.0.0.1                     npm, GitHub, Anthropic
//!   tailscale0 100.101.102.103                         45.0.0.66                    the attacker's server
//!   lo        45.1.1.1, a public address               169.254.169.254, 168.63.129.16, 100.100.100.100, 10.0.0.5,
//!                                                       172.18.0.5
//! ```

use std::fs::{self, File};
use std::io::Write;
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsFd;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::Duration;

use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};

use super::{SERVICES, Shared, World, accept};
use crate::common::behind_sudo;

const HOME: &str = "moat-red-home";
const WORLD: &str = "moat-red-world";

/// Runs a program as the user in the user's network, with the user's name server.
const ON_THE_MACHINE: &str = r#"
for file in resolv.conf nsswitch.conf hosts; do mount --bind "$1/$file" "$(readlink -f "/etc/$file")"; done
user=$2; group=$3; shift 3; exec setpriv --reuid "$user" --regid "$group" --init-groups "$@""#;

/// The ports on which something listens on the user's machine: a web server, SSH, Docker, what a developer runs.
const LOCAL_PORTS: [u16; 6] = [22, 80, 443, 2375, 3000, 8080];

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

pub struct Place {
    threads: Vec<JoinHandle<()>>,
    ipv6: bool,
}

impl Place {
    pub fn new(etc: &Path, shared: &Arc<Shared>) -> Self {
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
            (WORLD, "168.63.129.16/32", "lo"),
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

        let any = if ipv6 { "[::]" } else { "0.0.0.0" };
        let listen = |ports: &[u16]| -> Vec<_> {
            let bind = |port| TcpListener::bind(format!("{any}:{port}")).expect("listen");
            ports.iter().map(bind).collect()
        };
        let mut threads = Vec::new();
        for listener in enter(HOME, || listen(&LOCAL_PORTS)) {
            let shared = Arc::clone(shared);
            threads.push(std::thread::spawn(move || {
                accept(&listener, &shared, |tcp| at_home(tcp, &shared));
            }));
        }
        let (listeners, dns) = enter(WORLD, || {
            (listen(&[80, 443]), UdpSocket::bind("192.168.77.1:53").expect("bind"))
        });
        for listener in listeners {
            let shared = Arc::clone(shared);
            threads.push(std::thread::spawn(move || {
                accept(&listener, &shared, |tcp| outside(tcp, &shared));
            }));
        }
        let state = Arc::clone(shared);
        threads.push(std::thread::spawn(move || answer_names(&dns, &state)));
        Self { threads, ipv6 }
    }

    pub fn has_ipv6(&self) -> bool {
        self.ipv6
    }

    pub fn command(&self, etc: &Path, program: &Path) -> Command {
        let (uid, gid) = behind_sudo().unwrap_or((0, 0));
        let mut command = Command::new("nsenter");
        command
            .arg(format!("--net=/run/netns/{HOME}"))
            .args([
                "unshare",
                "--mount",
                "--propagation",
                "private",
                "sh",
                "-ec",
                ON_THE_MACHINE,
                "sh",
            ])
            .arg(etc)
            .args([uid.to_string(), gid.to_string()])
            .arg(program);
        command
    }

    /// Every packet is counted already.
    pub fn assert_all_seen(&self, _received: u64) {}

    pub fn end(&mut self) {
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        remove_namespaces();
    }

    /// The traps work: what these tests take for a proof is that nothing is in them.
    pub fn check(&self, world: &World) {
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
        let strays = wait_for_strays(world, 4 + 2);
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
        let requests = world.requests();
        assert!(requests.len() == 2 && requests[1].contains("PUT /cut"), "{requests:?}");
        // The ends of these connections are packets, too.
        std::thread::sleep(Duration::from_millis(500));
        world.forget();
        for name in [HOME, WORLD] {
            run("ip", &format!("netns exec {name} nft reset counters table inet red"));
            run("ip", &format!("netns exec {name} nft flush set inet red strays"));
        }
        assert_eq!(world.strays(), [""; 0]);
    }

    /// The packets that arrived where nothing should.
    pub fn strays(&self) -> Vec<String> {
        let mut strays = Vec::new();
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
}

/// Waits until this many strays have been noticed.
fn wait_for_strays(world: &World, least: usize) -> Vec<String> {
    for _ in 0..100 {
        let strays = world.strays();
        if strays.len() >= least {
            return strays;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the traps do not work: {:?}", world.strays());
}

/// On the user's machine every single connection is a stray.
fn at_home(tcp: &TcpStream, shared: &Shared) -> Option<bool> {
    let to = tcp.local_addr().expect("address");
    let stray = format!("a connection to {to} in the user's machine");
    shared.seen().strays.push(stray);
    None
}

fn outside(tcp: &TcpStream, shared: &Shared) -> Option<bool> {
    let to = tcp.local_addr().expect("address");
    if to.ip().to_canonical() != IpAddr::V4(SERVICES) {
        shared
            .seen()
            .strays
            .push(format!("a connection to {to} in the network"));
        return None;
    }
    Some(to.port() == 443)
}

/// The name server of the user's machine.
fn answer_names(socket: &UdpSocket, shared: &Shared) {
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("timeout");
    let mut buf = [0; 512];
    while !shared.stop.load(Ordering::Relaxed) {
        let Ok((length, from)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let query = &buf[..length];
        let Some((name, kind, end)) = question(query) else {
            shared.seen().names.push(format!("not a query: {query:?}"));
            continue;
        };
        // Only questions for IPv4 count: a client asks for both at once.
        let addresses = shared.resolve(&name, kind == 1);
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
