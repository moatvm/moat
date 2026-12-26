//! A guest with a TCP/IP stack of its own, against the whole network, with the services at its other end.

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::os::unix::net::UnixDatagram;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use moatvm_net::{Datagrams, Denial, Listener, Services};
use rustix::io::Errno;
use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::channel::{Denials, Inside, Outside, channel, frame_sockets};
use crate::filter::tests as frames;
use crate::stack::Stack;
use crate::{Config, run};

pub const CONFIG: Config = Config {
    host: Ipv4Addr::new(198, 18, 0, 1),
    host_mac: [6, 0, 0xc6, 0x12, 0, 1],
    guest: Ipv4Addr::new(198, 18, 0, 2),
    guest_mac: [6, 0, 0xc6, 0x12, 0, 2],
    prefix_length: 30,
    connections: 32,
};
const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const PATIENCE: Duration = Duration::from_secs(10);

/// Numbers that look random and are the same every time (xorshift).
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % limit
    }

    pub fn byte(&mut self) -> u8 {
        self.below(256) as u8
    }
}

/// The network card in the VM.
struct Card(UnixDatagram);
struct Received(Vec<u8>);
struct Send<'a>(&'a UnixDatagram);

impl RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Send<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, f: F) -> R {
        let mut frame = vec![0; length];
        let result = f(&mut frame);
        // The queue of a real card is full, too, now and then.
        while let Err(e) = self.0.send(&frame) {
            let full = e.kind() == ErrorKind::WouldBlock || e.raw_os_error() == Some(Errno::NOBUFS.raw_os_error());
            assert!(full, "the network is gone: {e}");
            thread::yield_now();
        }
        result
    }
}

impl Device for Card {
    type RxToken<'a> = Received;
    type TxToken<'a> = Send<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Received, Send<'_>)> {
        let mut frame = vec![0; 2048];
        let length = self.0.recv(&mut frame).ok()?;
        frame.truncate(length);
        Some((Received(frame), Send(&self.0)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Send<'_>> {
        Some(Send(&self.0))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = 1514;
        capabilities
    }
}

struct Guest {
    card: Card,
    interface: Interface,
    sockets: SocketSet<'static>,
    started: Instant,
    next_port: u16,
}

impl Guest {
    fn new(frames: UnixDatagram) -> Self {
        frames.set_nonblocking(true).expect("non-blocking");
        let mut card = Card(frames);
        let setup = smoltcp::iface::Config::new(EthernetAddress(CONFIG.guest_mac).into());
        let mut interface = Interface::new(setup, &mut card, smoltcp::time::Instant::ZERO);
        interface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::Ipv4(CONFIG.guest), CONFIG.prefix_length))
                .expect("room");
        });
        interface
            .routes_mut()
            .add_default_ipv4_route(CONFIG.host)
            .expect("room");
        Self {
            card,
            interface,
            sockets: SocketSet::new(Vec::new()),
            started: Instant::now(),
            next_port: 40_000,
        }
    }

    fn poll(&mut self) {
        let now = smoltcp::time::Instant::from_micros(self.started.elapsed().as_micros() as i64);
        self.interface.poll(now, &mut self.card, &mut self.sockets);
    }

    /// Goes on until `done` returns something.
    fn until<T>(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> Option<T>) -> T {
        let start = Instant::now();
        loop {
            self.poll();
            if let Some(result) = done(self) {
                return result;
            }
            assert!(start.elapsed() < PATIENCE, "{what}: takes too long");
            thread::sleep(Duration::from_micros(50));
        }
    }

    fn start(&mut self, address: Ipv4Addr, port: u16) -> SocketHandle {
        let buffer = || tcp::SocketBuffer::new(vec![0; 64 << 10]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        self.next_port += 1;
        socket
            .connect(
                self.interface.context(),
                (IpAddress::Ipv4(address), port),
                self.next_port,
            )
            .expect("connect");
        self.sockets.add(socket)
    }

    fn tcp(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(handle)
    }

    /// `None` if it is refused.
    fn connect(&mut self, address: Ipv4Addr, port: u16) -> Option<SocketHandle> {
        let handle = self.start(address, port);
        let open = self.until("connect", |guest| match guest.tcp(handle).state() {
            tcp::State::Established => Some(true),
            tcp::State::Closed => Some(false),
            _ => None,
        });
        open.then_some(handle)
    }

    fn write(&mut self, handle: SocketHandle, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let sent = self.until("write", |guest| {
                guest.tcp(handle).send_slice(bytes).ok().filter(|sent| *sent > 0)
            });
            bytes = &bytes[sent..];
        }
    }

    /// Everything up to the end of the connection, or up to `limit`.
    fn read(&mut self, handle: SocketHandle, limit: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = vec![0; 64 << 10];
        while out.len() < limit {
            let read = self.until("read", |guest| {
                let socket = guest.tcp(handle);
                match socket.recv_slice(&mut buf) {
                    Ok(0) => None,
                    Ok(length) => Some(length),
                    Err(_) => Some(0),
                }
            });
            if read == 0 {
                break;
            }
            out.extend(&buf[..read]);
        }
        out
    }
}

struct Network {
    guest: Guest,
    outside: Outside,
    denials: Denials,
    thread: JoinHandle<std::io::Error>,
}

fn network() -> Network {
    let (vm, frames) = frame_sockets().expect("sockets");
    let (inside, outside, denials) = channel(frames).expect("sockets");
    // As if they had gone to another process.
    let inside = Inside::from_descriptors(inside.into_descriptors());
    Network {
        guest: Guest::new(vm),
        outside,
        denials,
        thread: thread::spawn(move || run(inside, CONFIG)),
    }
}

/// Bytes that show if some are lost or in another order.
fn pattern(length: usize) -> Vec<u8> {
    let mut random = Random::new(7);
    (0..length).map(|_| random.byte()).collect()
}

/// Runs the guest, which blocks, next to the services.
async fn as_guest<T: std::marker::Send + 'static>(
    mut guest: Guest,
    f: impl FnOnce(&mut Guest) -> T + std::marker::Send + 'static,
) -> (Guest, T) {
    tokio::task::spawn_blocking(move || {
        let result = f(&mut guest);
        (guest, result)
    })
    .await
    .expect("the guest")
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_end_at_the_services() {
    let network = network();
    let mut services = network.outside.into_services().expect("services");
    let Services { web, dns_tcp, .. } = &mut services;
    let web = &mut web[0];
    let mut guest = network.guest;
    for (address, port) in [
        (ELSEWHERE, 443),
        (ELSEWHERE, 80),
        (CONFIG.host, 3128),
        (CONFIG.host, 443),
    ] {
        let service = async {
            let mut connection = web.accept().await.expect("accept");
            let mut request = String::new();
            connection.read_to_string(&mut request).await.expect("read");
            connection
                .write_all(request.to_uppercase().as_bytes())
                .await
                .expect("write");
        };
        let client = as_guest(guest, move |guest| {
            let connection = guest.connect(address, port).expect("connect");
            guest.write(connection, format!("hello {port}").as_bytes());
            // Says that this was all, and still gets the answer.
            guest.tcp(connection).close();
            guest.read(connection, usize::MAX)
        });
        let ((), (back, answer)) = tokio::join!(service, client);
        assert_eq!(String::from_utf8_lossy(&answer), format!("HELLO {port}"));
        guest = back;
    }

    let service = async {
        let mut connection = dns_tcp.accept().await.expect("accept");
        connection.write_all(b"dns").await.expect("write");
    };
    let client = as_guest(guest, |guest| {
        let connection = guest.connect(ELSEWHERE, 53).expect("connect");
        guest.read(connection, usize::MAX)
    });
    let ((), (_, answer)) = tokio::join!(service, client);
    assert_eq!(answer, b"dns");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_lost_in_either_direction() {
    let network = network();
    let mut services = network.outside.into_services().expect("services");
    let web = &mut services.web[0];
    const LENGTH: usize = 8 << 20;
    let service = async {
        let connection = web.accept().await.expect("accept");
        let (mut read, mut write) = connection.into_split();
        let sending = tokio::spawn(async move {
            write.write_all(&pattern(LENGTH)).await.expect("write");
        });
        let mut got = Vec::new();
        read.read_to_end(&mut got).await.expect("read");
        sending.await.expect("send");
        got
    };
    let client = as_guest(network.guest, |guest| {
        let connection = guest.connect(ELSEWHERE, 443).expect("connect");
        let (sent, mut offset, mut got) = (pattern(LENGTH), 0, Vec::<u8>::new());
        let mut buf = vec![0; 64 << 10];
        let start = Instant::now();
        while got.len() < LENGTH || offset < LENGTH {
            guest.poll();
            let socket = guest.tcp(connection);
            offset += socket.send_slice(&sent[offset..]).unwrap_or(0);
            if offset == LENGTH {
                socket.close();
            }
            let read = socket.recv_slice(&mut buf).unwrap_or(0);
            got.extend(&buf[..read]);
            assert!(start.elapsed() < 3 * PATIENCE, "{offset} sent, {} received", got.len());
        }
        guest.until("the end", |guest| {
            (!guest.tcp(connection).is_open() || guest.tcp(connection).state() == tcp::State::TimeWait).then_some(())
        });
        got
    });
    let (arrived, (_, got)) = tokio::join!(service, client);
    assert!(arrived == pattern(LENGTH), "{} bytes arrived", arrived.len());
    assert!(got == pattern(LENGTH), "{} bytes came back", got.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn queries_are_answered_from_the_address_that_was_asked() {
    let network = network();
    let mut services = network.outside.into_services().expect("services");
    let dns = &mut services.dns_udp;
    let service = async {
        let mut asked = Vec::new();
        let mut buf = [0; 512];
        for _ in 0..2 {
            let (length, peer) = dns.receive(&mut buf).await.expect("receive");
            asked.push((buf[..length].to_vec(), peer));
        }
        // In another order, so that the numbers matter.
        for (query, peer) in asked.into_iter().rev() {
            dns.answer(&query.to_ascii_uppercase(), peer);
        }
    };
    let client = as_guest(network.guest, |guest| {
        let ask = |guest: &mut Guest, port: u16, to: Ipv4Addr, query: &[u8]| {
            let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
            let mut socket = udp::Socket::new(buffer(), buffer());
            socket.bind(port).expect("bind");
            socket.send_slice(query, (IpAddress::Ipv4(to), 53)).expect("send");
            guest.sockets.add(socket)
        };
        let first = ask(guest, 5001, CONFIG.host, b"first");
        guest.poll();
        let second = ask(guest, 5002, ELSEWHERE, b"second");
        [(first, CONFIG.host, &b"FIRST"[..]), (second, ELSEWHERE, b"SECOND")].map(|(handle, address, want)| {
            let (answer, from) = guest.until("an answer", |guest| {
                let (answer, from) = guest.sockets.get_mut::<udp::Socket>(handle).recv().ok()?;
                Some((answer.to_vec(), from.endpoint))
            });
            (answer == want, from == (IpAddress::Ipv4(address), 53).into())
        })
    });
    let ((), (_, right)) = tokio::join!(service, client);
    assert_eq!(right, [(true, true); 2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn everything_else_is_refused_at_once_and_reported() {
    let network = network();
    let mut services = network.outside.into_services().expect("services");
    let Services { web, dns_tcp, .. } = &mut services;
    let (web, mut denials) = (&mut web[0], network.denials);
    let targets = [
        (ELSEWHERE, 22),
        (ELSEWHERE, 3128),
        (CONFIG.host, 22),
        (Ipv4Addr::new(192, 168, 1, 1), 8080),
    ];
    let (_, time) = as_guest(network.guest, move |guest| {
        let start = Instant::now();
        for (address, port) in targets {
            assert!(guest.connect(address, port).is_none(), "{address}:{port}");
        }
        start.elapsed()
    })
    .await;
    assert!(time < Duration::from_secs(1), "{time:?}");
    let mut got = Vec::new();
    while got.len() < targets.len() {
        let more = denials.next(PATIENCE).expect("denials");
        assert!(!more.is_empty(), "only {got:?}");
        got.extend(more);
    }
    let got: Vec<_> = got
        .iter()
        .map(|Denial { destination, port, .. }| (*destination, port.expect("a port")))
        .collect();
    assert_eq!(got, targets);
    assert_eq!(denials.counters().denied, targets.len() as u64);
    let nobody = Duration::from_millis(50);
    assert!(
        timeout(nobody, web.accept()).await.is_err(),
        "the proxy got a connection"
    );
    assert!(
        timeout(nobody, dns_tcp.accept()).await.is_err(),
        "the resolver got a connection"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_are_limited_and_places_come_back() {
    let network = network();
    let mut services = network.outside.into_services().expect("services");
    let web = &mut services.web[0];
    let mut guest = network.guest;
    for round in 0..3 {
        let service = async {
            let mut open = Vec::new();
            for _ in 0..CONFIG.connections {
                open.push(web.accept().await.expect("accept"));
            }
            open
        };
        let client = as_guest(guest, move |guest| {
            let open: Vec<_> = (0..CONFIG.connections)
                .map(|i| {
                    guest
                        .connect(ELSEWHERE, 443)
                        .unwrap_or_else(|| panic!("round {round}, connection {i}"))
                })
                .collect();
            assert!(guest.connect(ELSEWHERE, 443).is_none(), "one too many");
            open
        });
        let (services, (mut back, open)) = tokio::join!(service, client);
        // Once the service ends them, once the guest does, once by a reset.
        match round {
            0 => drop(services),
            1 => open.iter().for_each(|handle| back.tcp(*handle).close()),
            _ => open.iter().for_each(|handle| back.tcp(*handle).abort()),
        }
        (guest, ()) = as_guest(back, move |guest| {
            for handle in open {
                guest.until("the end", |guest| {
                    let socket = guest.tcp(handle);
                    if socket.state() == tcp::State::CloseWait {
                        socket.close();
                    }
                    matches!(
                        socket.state(),
                        tcp::State::Closed | tcp::State::TimeWait | tcp::State::FinWait2
                    )
                    .then_some(())
                });
                guest.tcp(handle).abort();
            }
            for _ in 0..100 {
                guest.poll();
                thread::sleep(Duration::from_millis(1));
            }
        })
        .await;
    }
}

/// A guest that takes nothing: the services and other connections go on, and later it gets everything.
#[tokio::test(flavor = "multi_thread")]
async fn a_guest_that_does_not_read_holds_up_only_itself() {
    let network = network();
    let mut services = network.outside.into_services().expect("services");
    let web = &mut services.web[0];
    let (mut guest, lazy) = as_guest(network.guest, |guest| guest.start(ELSEWHERE, 443)).await;
    let accepted = async { web.accept().await.expect("accept") };
    let connected = as_guest(guest, move |guest| {
        guest.until("connect", |guest| {
            (guest.tcp(lazy).state() == tcp::State::Established).then_some(())
        });
    });
    let (mut stream, (back, ())) = tokio::join!(accepted, connected);
    guest = back;
    let sending = tokio::spawn(async move {
        stream.write_all(&pattern(4 << 20)).await.expect("write");
    });
    // The frames pile up in the meantime, as nobody polls the guest.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!sending.is_finished(), "4 MiB cannot be on the way");

    let other = async {
        let mut stream = web.accept().await.expect("accept");
        stream.write_all(b"other").await.expect("write");
    };
    let client = as_guest(guest, move |guest| {
        let connection = guest.connect(ELSEWHERE, 443).expect("connect");
        let other = guest.read(connection, usize::MAX);
        (other, guest.read(lazy, usize::MAX))
    });
    let ((), (_, (other, all))) = tokio::join!(other, client);
    assert_eq!(other, b"other");
    assert!(all == pattern(4 << 20), "{} bytes", all.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn it_ends_with_the_session_and_with_the_vm() {
    for session in [true, false] {
        if !session && cfg!(target_os = "linux") {
            continue; // datagram sockets do not tell the other end there, and the stack is for macOS
        }
        let Network {
            guest, outside, thread, ..
        } = network();
        let (mut kept_guest, mut kept_outside) = (Some(guest), Some(outside));
        if session {
            kept_outside = None;
        } else {
            kept_guest = None;
        }
        let start = Instant::now();
        while !thread.is_finished() && start.elapsed() < PATIENCE {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(thread.is_finished(), "session gone: {session}");
        drop((kept_guest, kept_outside));
    }
}

/// Broken and odd frames, from a guest that wants to break something: no panic, no more than the limit, and nobody
/// gets to anything but the services.
#[tokio::test]
async fn hostile_frames() {
    let (vm, stack_end) = frame_sockets().expect("sockets");
    vm.set_nonblocking(true).expect("non-blocking");
    let (inside, outside, mut denials) = channel(stack_end).expect("sockets");
    let mut services = outside.into_services().expect("services");
    let mut stack = Stack::new(inside, CONFIG);
    let mut random = Random::new(3);
    let mut most = 0;
    let mut accepted = Vec::new();
    // More take longer: MOAT_FRAMES=1000000 cargo test --release -p moatvm-stack hostile
    let rounds = std::env::var("MOAT_FRAMES").map_or(30_000, |rounds| rounds.parse().expect("a number"));
    for round in 0..rounds {
        let port = [443, 80, 53, 22, 3128][random.below(5)];
        let address = [CONFIG.host, ELSEWHERE][random.below(2)];
        let mut frame = match random.below(8) {
            0 => frames::arp(),
            1 => frames::udp(address, port),
            _ => frames::tcp(address, port, [2, 0x10, 4, 0x11, 0x18, 0x14][random.below(6)]),
        };
        // Another connection, another place in it, and something behind the header.
        if frame.len() > 40 && frame[23] == 6 {
            frame[35] = random.below(64) as u8;
            frame[41] = random.below(4) as u8;
            frame[45] = random.below(4) as u8;
            frame[48] = random.byte();
            let more = random.below(40);
            frame.extend((0..more).map(|_| 1));
            let length = (frame.len() - 14) as u16;
            frame[16..18].copy_from_slice(&length.to_be_bytes());
            if random.below(4) == 0 {
                frame[46] = random.byte();
            }
        }
        if random.below(3) == 0 {
            let at = random.below(frame.len());
            frame[at] = random.byte();
        }
        if random.below(8) != 0 {
            checksums(&mut frame);
        }
        stack.feed(&frame);
        most = most.max(stack.connections());
        assert!(stack.connections() <= CONFIG.connections);
        assert!(
            stack
                .flows()
                .all(|flow| matches!(flow.port, 53 | 80 | 443) || (flow.port, flow.address) == (3128, CONFIG.host))
        );
        if round % 16 == 0 {
            while vm.recv(&mut [0; 2048]).is_ok() {}
            let _ = denials.next(Duration::ZERO);
            for listener in [&mut services.web[0], &mut services.dns_tcp] {
                if let Ok(stream) = timeout(Duration::from_micros(1), listener.accept()).await {
                    accepted.push(stream.expect("accept"));
                }
            }
            if accepted.len() > 8 {
                accepted.clear();
            }
        }
    }
    assert!(
        most > CONFIG.connections / 2,
        "at most {most} connections, so this has tested little"
    );
    assert!(
        stack.counters().denied > 1000 && stack.counters().spoofed > 1000,
        "{:?}",
        stack.counters()
    );
}

/// Makes the checksums right, so that a frame gets further than the first look at it.
fn checksums(frame: &mut [u8]) {
    fn sum(bytes: &[u8]) -> u32 {
        bytes
            .chunks(2)
            .map(|pair| u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0)))
            .sum()
    }
    fn fold(mut sum: u32) -> [u8; 2] {
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        (!(sum as u16)).to_be_bytes()
    }
    if frame.len() < 42 || frame[12..14] != [8, 0] {
        return;
    }
    frame[24..26].fill(0);
    let header = fold(sum(&frame[14..34]));
    frame[24..26].copy_from_slice(&header);
    let at = match frame[23] {
        6 if frame.len() >= 54 => 50,
        17 => 40,
        _ => return,
    };
    frame[at..at + 2].fill(0);
    let pseudo = sum(&frame[26..34]) + u32::from(frame[23]) + (frame.len() - 34) as u32;
    let segment = fold(pseudo + sum(&frame[34..]));
    frame[at..at + 2].copy_from_slice(&segment);
}

/// A network process that has been taken over: the session process neither fails nor waits for it, and its log does not
/// fill up.
#[tokio::test]
async fn a_hostile_network_process() {
    let (_vm, stack_end) = frame_sockets().expect("sockets");
    let (inside, outside, mut denials) = channel(stack_end).expect("sockets");
    let mut services = outside.into_services().expect("services");
    let short = Duration::from_millis(50);

    // Queries without a number, an empty one, and one that is longer than the buffer.
    for message in [&b""[..], b"1234567", b"12345678", b"abcdefghtoo long"] {
        inside.dns_udp.send(message).expect("send");
    }
    let mut buf = [0; 4];
    for want in [&b""[..], b"too "] {
        let (length, peer) = timeout(PATIENCE, services.dns_udp.receive(&mut buf))
            .await
            .expect("in time")
            .expect("receive");
        assert_eq!(&buf[..length], want);
        services.dns_udp.answer(b"answer", peer);
    }
    // Nobody takes the answers. This must return.
    for _ in 0..10_000 {
        services.dns_udp.answer(&[0; 1000], [0; 8]);
    }

    // Records that are none, and far too many that are.
    let start = Instant::now();
    let (mut reported, mut sent) = (0, 0);
    let mut random = Random::new(5);
    while sent < 20_000 {
        let length = [32, 32, 32, 0, 31, 33, 200][random.below(7)];
        let mut record: Vec<u8> = (0..length).map(|_| random.byte()).collect();
        if let Some(kind) = record.first_mut() {
            *kind %= 4;
        }
        match inside.denials.send(&record) {
            Ok(_) => sent += 1,
            Err(_) => reported += denials.next(Duration::ZERO).expect("denials").len(),
        }
    }
    let allowed = 100 + 20 * (start.elapsed().as_secs() as usize + 1);
    assert!((1..=allowed).contains(&reported), "{reported} of {sent} were reported");
    let before = denials.counters();
    while !denials.next(Duration::ZERO).expect("denials").is_empty() {}
    crate::channel::report(&inside.denials, None, Default::default());
    denials.next(short).expect("denials");
    assert!(denials.counters().denied >= before.denied, "the counters went back");

    // It asks for connections and never takes them. At some point there are no more, and nothing hangs or spins.
    let mut asked = 0;
    let mut accepted = Vec::new();
    loop {
        while asked < 100_000 && crate::channel::request(&inside.web).is_ok() {
            asked += 1;
        }
        match timeout(short, services.web[0].accept()).await {
            // As the proxy does: it ends connections that say nothing.
            Ok(connection) => accepted.push(connection.map(drop)),
            Err(_) => break,
        }
    }
    assert!(accepted.len() < 100_000, "it is answered without end");
    assert!(timeout(short, services.web[0].accept()).await.is_err());

    // It ends: nothing comes any more, and only the denials say so.
    drop(inside);
    assert!(timeout(short, services.dns_tcp.accept()).await.is_err());
    assert!(timeout(short, services.dns_udp.receive(&mut buf)).await.is_err());
    let ended = (0..1000).any(|_| denials.next(Duration::ZERO).is_err());
    assert!(
        ended || cfg!(target_os = "linux"),
        "the end of the network process went unnoticed"
    );
}

/// The guest and the service both say their last word, while the service has not read everything yet.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_bytes_arrive_when_both_ends_close() {
    const LENGTH: usize = 60_000;
    let network = network();
    let mut services = network.outside.into_services().expect("services");
    let mut guest = network.guest;
    for _ in 0..20 {
        let service = async {
            let mut connection = services.web[0].accept().await.expect("accept");
            connection.shutdown().await.expect("shut down");
            tokio::time::sleep(Duration::from_millis(20)).await;
            let mut got = Vec::new();
            connection.read_to_end(&mut got).await.expect("read");
            got
        };
        let client = as_guest(guest, |guest| {
            let connection = guest.connect(ELSEWHERE, 443).expect("connect");
            guest.write(connection, &pattern(LENGTH));
            guest.tcp(connection).close();
            guest.until("the end", |guest| {
                let state = guest.tcp(connection).state();
                matches!(state, tcp::State::Closed | tcp::State::TimeWait).then_some(())
            });
            guest.sockets.remove(connection);
        });
        let (got, (back, ())) = tokio::join!(service, client);
        assert!(got == pattern(LENGTH), "{} bytes arrived", got.len());
        guest = back;
    }
}

/// The service answers and closes before the network process has even taken the connection. macOS throws away what is in
/// a socket on its way to another process if nobody else has it open.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_can_answer_and_close_at_once() {
    const TIMES: usize = 300;
    let network = network();
    let mut services = network.outside.into_services().expect("services");
    let service = async {
        for _ in 0..TIMES {
            let mut connection = services.web[0].accept().await.expect("accept");
            connection.write_all(b"busy").await.expect("write");
        }
    };
    let client = as_guest(network.guest, |guest| {
        let answered = (0..TIMES).filter(|_| {
            let connection = guest.connect(ELSEWHERE, 443).expect("connect");
            let answer = guest.read(connection, usize::MAX);
            guest.tcp(connection).close();
            guest.poll();
            guest.sockets.remove(connection);
            answer == b"busy"
        });
        answered.count()
    });
    let ((), (_, answered)) = tokio::join!(service, client);
    assert_eq!(answered, TIMES);
}

/// The service refuses a request in the middle of its body. The guest gets the reason, not only a reset.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_arrives_although_the_service_stops_reading() {
    const LENGTH: usize = 40_000;
    let network = network();
    let mut services = network.outside.into_services().expect("services");
    let mut guest = network.guest;
    for _ in 0..20 {
        let service = async {
            let mut connection = services.web[0].accept().await.expect("accept");
            connection.read_exact(&mut [0; 1000]).await.expect("read");
            connection.write_all(&pattern(LENGTH)).await.expect("write");
        };
        let client = as_guest(guest, |guest| {
            let connection = guest.connect(ELSEWHERE, 443).expect("connect");
            // More than fits on the way, so that some of it comes after the service has closed.
            guest.write(connection, &pattern(1 << 20));
            let answer = guest.read(connection, usize::MAX);
            guest.tcp(connection).abort();
            guest.poll();
            guest.sockets.remove(connection);
            answer
        });
        let ((), (back, answer)) = tokio::join!(service, client);
        assert!(answer == pattern(LENGTH), "{} bytes arrived", answer.len());
        guest = back;
    }
}

/// Programs that do not close what the service has closed cannot use up the places.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_only_the_service_ends_does_not_stay() {
    let network = network();
    let mut services = network.outside.into_services().expect("services");
    let service = async {
        for _ in 0..CONFIG.connections {
            drop(services.web[0].accept().await.expect("accept"));
        }
        services.web[0].accept().await.expect("accept")
    };
    let client = as_guest(network.guest, |guest| {
        let open: Vec<_> = (0..CONFIG.connections)
            .map(|_| guest.connect(ELSEWHERE, 443).expect("connect"))
            .collect();
        for handle in &open {
            guest.until("the end of the service", |guest| {
                (guest.tcp(*handle).state() == tcp::State::CloseWait).then_some(())
            });
        }
        assert!(guest.connect(ELSEWHERE, 443).is_none(), "they still have their places");
        for handle in &open {
            guest.until("the end", |guest| {
                (guest.tcp(*handle).state() == tcp::State::Closed).then_some(())
            });
        }
        assert!(guest.connect(ELSEWHERE, 443).is_some(), "the places are free again");
    });
    timeout(PATIENCE * 2, async { tokio::join!(service, client) })
        .await
        .expect("in time");
}
