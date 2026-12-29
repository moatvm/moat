//! A guest that is only a network namespace tries to get past the firewall. It is connected with a pair of virtual
//! network cards instead of a tap device; everything else is what a VM gets. Run with `make test-root`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use super::*;
use crate::Reason;

/// A namespace that is removed at the end of a test, also of one that fails.
struct Temporary(Namespace);

impl Temporary {
    fn new(name: &str) -> Self {
        Self(Namespace::new(format!("moat-test-{}-{name}", std::process::id())))
    }
}

impl std::ops::Deref for Temporary {
    type Target = Namespace;

    fn deref(&self) -> &Namespace {
        &self.0
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = self.0.delete();
    }
}

/// The two sides of a network.
struct Playground {
    host: Temporary,
    guest: Temporary,
    sockets: Sockets,
    denials: Denials,
}

impl Playground {
    fn new() -> Self {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let (host, guest) = (
            Temporary::new(&format!("{number}-host")),
            Temporary::new(&format!("{number}-guest")),
        );
        for namespace in [&host, &guest] {
            ip(&["netns", "add", &namespace.name]).expect("make a namespace");
        }
        host.enter(|| {
            sysctls()?;
            let peer = ["peer", "name", "eth0", "address", GUEST_MAC, "netns", &guest.name];
            ip(&[&["link", "add", TAP, "type", "veth"], &peer[..]].concat())?;
            configure()
        })
        .expect("set up the host's side");
        guest
            .enter(|| {
                ip(&[
                    "addr",
                    "add",
                    &format!("{GUEST_ADDRESS}/{PREFIX_LENGTH}"),
                    "dev",
                    "eth0",
                ])?;
                ip(&["link", "set", "eth0", "up"])?;
                ip(&["route", "add", "default", "via", &HOST_ADDRESS.to_string()])
            })
            .expect("set up the guest's side");
        let denials = host.denials().expect("subscribe to the packet log");
        let sockets = host.sockets().expect("open the sockets");
        Self {
            host,
            guest,
            sockets,
            denials,
        }
    }

    /// Connects from the guest, from any free port.
    fn connect(&self, to: (Ipv4Addr, u16)) -> io::Result<TcpStream> {
        self.guest
            .enter(|| TcpStream::connect_timeout(&SocketAddr::from(to), Duration::from_secs(3)))
    }

    fn send_udp(&self, to: (IpAddr, u16)) -> io::Result<UdpSocket> {
        self.guest.enter(|| {
            let socket = UdpSocket::bind(if to.0.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
            socket.set_read_timeout(Some(Duration::from_secs(1)))?;
            socket.send_to(b"hello", to)?;
            Ok(socket)
        })
    }

    fn counters(&self) -> Counters {
        self.host.counters().expect("read the counters")
    }

    /// The next stopped packet that goes to `destination`.
    fn denial(&mut self, destination: Ipv4Addr) -> Denial {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let denials = self
                .denials
                .next(Duration::from_millis(200))
                .expect("read the packet log");
            if let Some(denial) = denials.into_iter().find(|d| d.destination == destination) {
                return denial;
            }
        }
        panic!("no log entry for a packet to {destination}");
    }
}

fn accepted(listener: &TcpListener) -> bool {
    // The connection is complete in the guest, so it is in the queue here, or will be in a moment.
    for _ in 0..50 {
        match listener.accept() {
            Ok(_) => return true,
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    false
}

const ANYWHERE: Ipv4Addr = Ipv4Addr::new(1, 2, 3, 4);

#[test]
#[ignore = "needs root: make test-root"]
fn the_services_are_reachable_wherever_the_guest_connects_to() {
    let p = Playground::new();
    for (to, listener) in [
        ((HOST_ADDRESS, 80), &p.sockets.http),
        ((HOST_ADDRESS, 443), &p.sockets.https),
        ((HOST_ADDRESS, 3128), &p.sockets.proxy),
        ((HOST_ADDRESS, 53), &p.sockets.dns_tcp),
        ((ANYWHERE, 80), &p.sockets.http),
        ((ANYWHERE, 443), &p.sockets.https),
        ((ANYWHERE, 53), &p.sockets.dns_tcp),
        // What must not be reached is not: the connection ends at the proxy, which decides by name.
        ((Ipv4Addr::new(169, 254, 169, 254), 80), &p.sockets.http),
        ((Ipv4Addr::new(192, 168, 1, 1), 443), &p.sockets.https),
    ] {
        let _stream = p.connect(to).unwrap_or_else(|e| panic!("connect to {to:?}: {e}"));
        assert!(accepted(listener), "the connection to {to:?} arrived somewhere else");
    }

    // A query to any name server ends at ours, and the answer looks as if it came from the one that was asked.
    let guest = p.send_udp((IpAddr::from([8, 8, 8, 8]), 53)).expect("send");
    let mut buf = [0; 16];
    p.sockets.dns_udp.set_nonblocking(false).expect("block");
    p.sockets
        .dns_udp
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set a timeout");
    let (length, from) = p.sockets.dns_udp.recv_from(&mut buf).expect("receive the query");
    assert_eq!(
        (&buf[..length], from.ip()),
        (&b"hello"[..], IpAddr::from(GUEST_ADDRESS))
    );
    p.sockets.dns_udp.send_to(b"answer", from).expect("answer");
    let (length, from) = guest.recv_from(&mut buf).expect("receive the answer");
    assert_eq!(
        (&buf[..length], from),
        (&b"answer"[..], SocketAddr::from(([8, 8, 8, 8], 53)))
    );
    assert_eq!(p.counters().denied, 0);
}

#[test]
#[ignore = "needs root: make test-root"]
fn nothing_else_is_reachable() {
    let mut p = Playground::new();
    // Something on this machine that listens on every address it has.
    let service = TcpListener::bind("0.0.0.0:0").expect("listen");
    service.set_nonblocking(true).expect("non-blocking");
    let port = service.local_addr().expect("address").port();
    let own = host_address();
    for to in [
        (HOST_ADDRESS, 22),
        (HOST_ADDRESS, port),
        (own, port),
        (own, 3128),
        (ANYWHERE, 22),
        (ANYWHERE, 3128),
        (ANYWHERE, 853),
        (Ipv4Addr::new(10, 0, 0, 5), 22),
        (Ipv4Addr::new(100, 100, 100, 100), 8080),
        (Ipv4Addr::new(198, 18, 0, 3), 9000),
    ] {
        let start = Instant::now();
        let before = p.counters().denied;
        assert!(p.connect(to).is_err(), "the guest reached {to:?}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{to:?}: no answer instead of a refusal"
        );
        // The kernel of the guest itself refuses broadcast addresses.
        if to.0 != Ipv4Addr::new(198, 18, 0, 3) {
            assert!(p.counters().denied > before, "the attempt at {to:?} was not counted");
            let denial = p.denial(to.0);
            assert_eq!(
                (denial.reason, denial.protocol, denial.port),
                (Reason::Denied, 6, Some(to.1))
            );
        }
    }
    assert!(service.accept().is_err(), "a connection arrived on the host");

    for to in [
        (ANYWHERE, 443),
        (HOST_ADDRESS, 443),
        (HOST_ADDRESS, 5353),
        (own, 53_000),
    ] {
        let socket = p.send_udp((to.0.into(), to.1)).expect("send");
        assert!(socket.recv(&mut [0; 16]).is_err(), "an answer over UDP from {to:?}");
        let denial = p.denial(to.0);
        assert_eq!((denial.protocol, denial.port), (17, Some(to.1)));
    }
}

/// An address of this machine in its own network.
fn host_address() -> Ipv4Addr {
    let output = run(tool("ip").args(["-4", "-j", "addr", "show", "scope", "global"])).expect("list addresses");
    let interfaces: serde_json::Value = serde_json::from_slice(&output).expect("JSON");
    let first = interfaces[0]["addr_info"][0]["local"].as_str().unwrap_or("127.0.0.1");
    first.parse().expect("an IPv4 address")
}

#[test]
#[ignore = "needs root: make test-root"]
fn other_protocols_are_stopped() {
    let mut p = Playground::new();
    // An echo request, and a protocol nobody uses (253, for experiments).
    for (protocol, to) in [(1, HOST_ADDRESS), (1, ANYWHERE), (253, ANYWHERE), (47, HOST_ADDRESS)] {
        let before = p.counters().denied;
        p.guest
            .enter(|| {
                let raw = rustix::net::ipproto::ICMP;
                let number = std::num::NonZero::new(u32::from(protocol)).map(rustix::net::Protocol::from_raw);
                let socket = rustix::net::socket(AddressFamily::INET, SocketType::RAW, number.or(Some(raw)))?;
                let echo = [8, 0, 0xf7, 0xff, 0, 0, 0, 0];
                rustix::net::sendto(&socket, &echo, SendFlags::empty(), &SocketAddr::from((to, 0)))?;
                Ok(())
            })
            .expect("send");
        let denial = p.denial(to);
        assert_eq!((denial.protocol, denial.port), (protocol, None));
        assert_eq!(p.counters().denied, before + 1);
    }
}

#[test]
#[ignore = "needs root: make test-root"]
fn forged_sources_are_dropped() {
    let mut p = Playground::new();
    let forged = Ipv4Addr::new(198, 18, 0, 77);
    // A forger needs no answer to its ARP requests, which it would not get.
    let output = p
        .host
        .enter(|| run(tool("ip").args(["-j", "link", "show", TAP])))
        .expect("show the interface");
    let link: serde_json::Value = serde_json::from_slice(&output).expect("JSON");
    let mac = link[0]["address"].as_str().expect("an address").to_owned();
    let know_host = || {
        ip(&[
            "neigh",
            "replace",
            &HOST_ADDRESS.to_string(),
            "lladdr",
            &mac,
            "dev",
            "eth0",
        ])
    };
    p.guest
        .enter(|| {
            ip(&["addr", "add", &format!("{forged}/32"), "dev", "eth0"])?;
            know_host()?;
            let socket = UdpSocket::bind((forged, 0))?;
            socket.send_to(b"hello", (HOST_ADDRESS, 53))
        })
        .expect("send");
    let denial = p.denial(HOST_ADDRESS);
    assert_eq!((denial.reason, denial.source), (Reason::Spoofed, forged));

    // Another network card: not even an allowed connection works.
    p.guest
        .enter(|| {
            ip(&["link", "set", "eth0", "address", "06:00:00:00:00:99"])?;
            know_host()?;
            let socket = UdpSocket::bind((GUEST_ADDRESS, 0))?;
            socket.send_to(b"hello", (HOST_ADDRESS, 53))
        })
        .expect("send");
    let denial = p.denial(HOST_ADDRESS);
    assert_eq!((denial.reason, denial.source), (Reason::Spoofed, GUEST_ADDRESS));
    assert!(p.counters().spoofed >= 2);
    assert!(p.sockets.dns_udp.recv(&mut [0; 16]).is_err(), "a forged query arrived");
}

#[test]
#[ignore = "needs root: make test-root"]
fn there_is_no_ipv6() {
    if !Path::new("/proc/sys/net/ipv6").exists() {
        eprintln!("skipped: this kernel has no IPv6");
        return;
    }
    // Each of the two layers is enough. The last case shows that the test would see a packet.
    for (firewall, disabled, want) in [
        (true, true, false),
        (false, true, false),
        (true, false, false),
        (false, false, true),
    ] {
        let p = Playground::new();
        let listener = p
            .host
            .enter(|| {
                if !firewall {
                    run(tool("nft").args(["delete", "table", "inet", "moat"]))?;
                }
                if !disabled {
                    fs::write(format!("/proc/sys/net/ipv6/conf/{TAP}/disable_ipv6"), "0")?;
                }
                UdpSocket::bind("[::]:5300")
            })
            .expect("prepare the host's side");
        listener
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("set a timeout");
        let sender = p
            .guest
            .enter(|| {
                ip(&["addr", "add", "fd00::2/64", "dev", "eth0", "nodad"])?;
                UdpSocket::bind("[::]:0")
            })
            .expect("prepare the guest");
        let index = rustix::net::netdevice::name_to_index(&sender, "eth0").expect("eth0");
        // To every node on the link.
        let to = SocketAddrV6::new("ff02::1".parse().expect("an address"), 5300, 0, index);
        let arrived = (0..10).any(|_| {
            sender.send_to(b"hello", to).expect("send");
            listener.recv(&mut [0; 16]).is_ok()
        });
        assert_eq!(arrived, want, "firewall: {firewall}, IPv6 disabled: {disabled}");
    }
}

#[test]
#[ignore = "needs root: make test-root"]
fn connections_are_limited() {
    let p = Playground::new();
    let mut open = Vec::new();
    let refused = p
        .guest
        .enter(|| {
            for _ in 0..600 {
                match TcpStream::connect_timeout(&(HOST_ADDRESS, 53).into(), Duration::from_secs(3)) {
                    Ok(stream) => open.push(stream),
                    Err(e) => return Ok(Some(e.kind())),
                }
            }
            Ok(None)
        })
        .expect("connect");
    assert_eq!(
        refused,
        Some(io::ErrorKind::ConnectionRefused),
        "{} connections are open",
        open.len()
    );
    assert_eq!(open.len(), 512);
    assert!(
        p.connect((HOST_ADDRESS, 443)).is_ok(),
        "DNS must not use up the proxy's connections"
    );
}

/// The namespace is what keeps the guest in; the rules are the second layer. So the guest stays in without them.
#[test]
#[ignore = "needs root: make test-root"]
fn without_the_firewall_there_is_still_no_way_out() {
    let p = Playground::new();
    let service = TcpListener::bind("0.0.0.0:0").expect("listen");
    service.set_nonblocking(true).expect("non-blocking");
    let port = service.local_addr().expect("address").port();
    let (interfaces, routes) = p
        .host
        .enter(|| {
            run(tool("nft").args(["delete", "table", "inet", "moat"]))?;
            assert_eq!(fs::read_to_string("/proc/sys/net/ipv4/ip_forward")?.trim(), "0");
            Ok((run(tool("ip").args(["-o", "link"]))?, run(tool("ip").args(["route"]))?))
        })
        .expect("remove the rules");
    let interfaces = String::from_utf8_lossy(&interfaces).into_owned();
    let names: Vec<_> = interfaces
        .lines()
        .filter_map(|l| l.split([':', '@']).nth(1))
        .map(str::trim)
        .collect();
    assert_eq!(names, ["lo", TAP]);
    let routes = String::from_utf8_lossy(&routes).into_owned();
    assert!(
        routes.starts_with("198.18.0.0/30 dev tap0") && routes.lines().count() == 1,
        "{routes}"
    );
    for to in [(host_address(), port), (ANYWHERE, 80), (ANYWHERE, 443)] {
        let error = p
            .guest
            .enter(|| Ok(TcpStream::connect_timeout(&SocketAddr::from(to), Duration::from_millis(500)).err()));
        assert!(error.expect("try").is_some(), "the guest reached {to:?}");
    }
    assert!(service.accept().is_err(), "a connection arrived on the host");
}

#[test]
#[ignore = "needs root: make test-root"]
fn a_tap_device_gets_the_same_network() {
    let namespace = Temporary::new("tap");
    namespace.create(2_100_000_000).expect("create");
    let sockets = namespace.sockets().expect("open the sockets");
    assert_eq!(namespace.counters().expect("read the counters"), Counters::default());
    // Somebody still holds the sockets, and the namespace goes away nevertheless.
    namespace.delete().expect("delete");
    assert!(!namespace.path().exists());
    drop(sockets);
    namespace.delete().expect("deleting twice is fine");
}
