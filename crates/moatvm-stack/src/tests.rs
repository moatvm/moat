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

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 0x10;
const URG: u8 = 0x20;
/// Window scaling by nothing. Only a guest that has asked for it gets it in the other direction.
const SCALING: [u8; 4] = [3, 3, 0, 1];

/// A segment that is right in everything but what the caller gets wrong.
struct Segment<'a> {
    port: u16,
    flags: u8,
    sequence: u32,
    acknowledged: u32,
    window: u16,
    /// Whole groups of four bytes.
    options: &'a [u8],
    payload: &'a [u8],
}

impl Segment<'_> {
    fn frame(&self) -> Vec<u8> {
        let mut frame = frames::tcp(ELSEWHERE, 443, self.flags);
        frame[34..36].copy_from_slice(&self.port.to_be_bytes());
        frame[38..42].copy_from_slice(&self.sequence.to_be_bytes());
        frame[42..46].copy_from_slice(&self.acknowledged.to_be_bytes());
        frame[46] = ((5 + self.options.len() / 4) << 4) as u8;
        frame[48..50].copy_from_slice(&self.window.to_be_bytes());
        // An urgent pointer that points anywhere.
        frame[52..54].copy_from_slice(&(self.sequence as u16).to_be_bytes());
        frame.extend(self.options);
        frame.extend(self.payload);
        let length = (frame.len() - 14) as u16;
        frame[16..18].copy_from_slice(&length.to_be_bytes());
        checksums(&mut frame);
        frame
    }
}

/// The last sequence number and acknowledgement that the stack has sent to `port`, apart from resets, whose numbers are
/// those of the segment they answer.
fn heard(vm: &UnixDatagram, port: u16) -> Option<(u32, u32)> {
    let mut last = None;
    let mut frame = [0; 2048];
    while let Ok(length) = vm.recv(&mut frame) {
        if length >= 54 && frame[23] == 6 && frame[36..38] == port.to_be_bytes() && frame[47] & RST == 0 {
            let number = |at: usize| u32::from_be_bytes([frame[at], frame[at + 1], frame[at + 2], frame[at + 3]]);
            let flags = u32::from(frame[47] & (SYN | FIN) != 0);
            last = Some((number(38).wrapping_add(flags), number(42)));
        }
    }
    last
}

/// A guest that sends more than the window that the stack has offered, all of it before the stack can answer: what is
/// beyond the window is thrown away, and the rest arrives as it was.
#[tokio::test]
async fn more_than_the_window_at_once() {
    const START: u32 = 1000;
    /// All that the stack looks at in one turn.
    const SEGMENTS: usize = 64;
    let bytes = pattern(SEGMENTS * 1460);
    let in_order: Vec<_> = (0..SEGMENTS).collect();
    let first_one_last: Vec<_> = (1..SEGMENTS).chain([0]).collect();
    for (name, options, order, last) in [
        ("with scaling", &SCALING[..], &in_order, ACK),
        ("without", &[], &in_order, ACK),
        ("with an end", &SCALING, &in_order, ACK | FIN),
        ("urgent", &SCALING, &in_order, ACK | URG),
        ("with scaling, out of order", &SCALING, &first_one_last, ACK),
        ("without, out of order", &[], &first_one_last, ACK),
    ] {
        let (vm, stack_end) = frame_sockets().expect("sockets");
        vm.set_nonblocking(true).expect("non-blocking");
        let (inside, outside, _denials) = channel(stack_end).expect("sockets");
        let mut services = outside.into_services().expect("services");
        let mut stack = Stack::new(inside, CONFIG);
        let segment = Segment {
            port: 40_000,
            flags: SYN,
            sequence: START,
            acknowledged: 0,
            window: u16::MAX,
            options,
            payload: &[],
        };
        // The stack asks for the MAC first.
        vm.send(&frames::arp()).expect("send");
        vm.send(&segment.frame()).expect("send");
        stack.turn_once();
        let (acknowledged, _) = heard(&vm, 40_000).expect("an answer");
        for &number in order {
            let at = number * 1460;
            let segment = Segment {
                flags: if number + 1 == SEGMENTS { last } else { ACK },
                sequence: START + 1 + at as u32,
                acknowledged,
                options: &[],
                payload: &bytes[at..at + 1460],
                ..segment
            };
            vm.send(&segment.frame()).expect("send");
        }
        stack.turn_once();

        // It takes a few turns to hand a connection over.
        let mut service = None;
        for _ in 0..10 {
            if let Ok(stream) = timeout(Duration::from_millis(5), services.web[0].accept()).await {
                service = Some(stream.expect("accept"));
                break;
            }
            stack.turn_once();
        }
        let mut service = service.expect(name);
        let mut got: Vec<u8> = Vec::new();
        for _ in 0..50 {
            stack.turn_once();
            let mut buf = vec![0; bytes.len()];
            while let Ok(Ok(length @ 1..)) = timeout(Duration::from_millis(5), service.read(&mut buf)).await {
                got.extend(&buf[..length]);
            }
        }
        assert!(got.len() > 60_000, "{name}: only {} bytes arrived", got.len());
        assert!(
            got.len() <= usize::from(u16::MAX),
            "{name}: {} bytes, more than was offered",
            got.len()
        );
        assert!(got == bytes[..got.len()], "{name}: other bytes arrived");
        let (_, next) = heard(&vm, 40_000).expect("an answer");
        assert_eq!(next, START + 1 + got.len() as u32, "{name}");
    }
}

/// A guest that keeps to the rules far enough that its segments are looked at, and breaks them at the edges: around the
/// window, with every combination of flags, with odd options, with many segments before an answer. Services read,
/// write and end at any time.
#[tokio::test]
async fn hostile_segments() {
    let (vm, stack_end) = frame_sockets().expect("sockets");
    vm.set_nonblocking(true).expect("non-blocking");
    let (inside, outside, _denials) = channel(stack_end).expect("sockets");
    let mut services = outside.into_services().expect("services");
    let mut stack = Stack::new(inside, CONFIG);
    vm.send(&frames::arp()).expect("send");
    let mut random = Random::new(11);
    let bytes = pattern(1460);
    // More take longer: MOAT_CONNECTIONS=100000 cargo test --release -p moatvm-stack hostile
    let connections = std::env::var("MOAT_CONNECTIONS").map_or(300, |number| number.parse().expect("a number"));
    let (mut opened, mut moved, mut served) = (0, 0, 0);
    for number in 0..connections {
        let port = 1024 + number as u16 % 60_000;
        let mut next = [0, u32::MAX - 1000, i32::MAX as u32 - 1000][random.below(3)];
        // Scaling, a segment size, selective acknowledgements, a time, and nonsense.
        let all: [&[u8]; 7] = [
            &SCALING,
            &[3, 3, 14, 1],
            &[3, 3, 255, 1],
            &[2, 4, 0, 0],
            &[2, 4, 255, 255],
            &[4, 2, 1, 1],
            &[8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1],
        ];
        let options: Vec<u8> = all
            .into_iter()
            .filter(|_| random.below(2) == 0)
            .flatten()
            .copied()
            .collect();
        let mut segment = Segment {
            port,
            flags: SYN,
            sequence: next,
            acknowledged: 0,
            window: random.below(1 << 16) as u16,
            options: &options,
            payload: &[],
        };
        vm.send(&segment.frame()).expect("send");
        stack.turn_once();
        let Some((acknowledged, _)) = heard(&vm, port) else {
            continue; // options that make no sense
        };
        opened += 1;
        (segment.options, segment.acknowledged) = (&[], acknowledged);
        next = next.wrapping_add(1);
        let mut service = None;
        for _ in 0..random.below(12) {
            // Often more than the window, in one go.
            let mut at = [0, 1, 1460, 32_768, 65_535, 65_536, 131_070][random.below(7)] as u32;
            let backwards = random.below(4) == 0;
            for _ in 0..random.below(70) {
                let length = [1460, 1460, 1, 0, random.below(1460)][random.below(5)];
                let odd = [0, 0, 0, 1, u32::MAX, 65_535, random.below(1 << 18) as u32][random.below(7)];
                segment.sequence = next.wrapping_add(at).wrapping_add(odd);
                segment.flags = match random.below(40) {
                    0 => ACK | FIN,
                    1 => ACK | URG,
                    2 => ACK | PSH | URG | FIN,
                    3 => SYN | ACK,
                    4 => SYN,
                    5 if random.below(8) == 0 => RST,
                    _ => ACK,
                };
                segment.window = [0, 1, u16::MAX, random.below(1 << 16) as u16][random.below(4)];
                segment.payload = &bytes[..length];
                let kept = segment.acknowledged;
                let ahead = [0, 0, 0, 0, 1, 1460, 65_536, u32::MAX][random.below(8)];
                segment.acknowledged = kept.wrapping_add(ahead);
                let _ = vm.send(&segment.frame());
                segment.acknowledged = kept;
                at = if backwards {
                    at.wrapping_sub(length as u32)
                } else {
                    at.wrapping_add(length as u32)
                };
            }
            stack.turn_once();
            if random.below(3) > 0
                && let Some((acknowledged, expected)) = heard(&vm, port)
            {
                moved += usize::from(expected != next);
                (segment.acknowledged, next) = (acknowledged, expected);
            }
            if service.is_none() {
                service = timeout(Duration::from_micros(1), services.web[0].accept())
                    .await
                    .ok()
                    .and_then(Result::ok);
                served += usize::from(service.is_some());
            }
            if let Some(stream) = &mut service {
                let short = Duration::from_micros(1);
                match random.below(4) {
                    0 => drop(timeout(short, stream.read(&mut [0; 40_000])).await),
                    1 => drop(timeout(short, stream.write_all(&[1; 40_000])).await),
                    2 if random.below(4) == 0 => service = None,
                    _ => {}
                }
            }
            stack.turn_once();
        }
        // Its place is needed for the next one. A reset counts only with the right number, which can still be on its way.
        for _ in 0..3 {
            if let Some((_, expected)) = heard(&vm, port) {
                next = expected;
            }
            stack.turn_once();
        }
        (segment.sequence, segment.flags, segment.payload) = (next, RST, &[]);
        let _ = vm.send(&segment.frame());
        drop(service);
        stack.turn_once();
        assert!(stack.connections() <= CONFIG.connections);
    }
    assert!(
        opened > connections / 4 && moved > connections / 4 && served > connections / 4,
        "{opened} connections, {moved} went on, {served} were served, so this has tested little"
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
