//! Ends the connections of the guest and passes them on.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::time::{Duration, Instant};

use moatvm_log::PacketReason as Reason;
use moatvm_net::{Counters, Denial};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr};

use crate::Config;
use crate::channel::{self, Inside, MAX_DATAGRAM};
use crate::filter::{Flow, Service, Verdict, judge};
use crate::limit::Limiter;
use crate::link::{Link, MAX_FRAME};

/// For DNS over UDP, and for what goes to the guest on a connection.
const BUFFER: usize = 64 << 10;
/// For what comes from the guest on a connection, and so the most that it may send before there is an answer. Not a byte
/// more: from 64 KiB on smoltcp scales the window, but the one in its SYN|ACK never is, and smoltcp 0.14 remembers it as
/// if it were. Up to its next answer it would take twice as much as it has room for, and panic. A guest gets there with
/// one connection and 45 full segments at once.
const WINDOW: usize = u16::MAX as usize;
/// Frames of the guest between two looks at everything else.
const FRAMES: usize = 64;
/// How long a connection may take to be established.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long the guest may leave something unanswered that was sent to it.
const SILENCE: Duration = Duration::from_secs(120);
/// How long the guest may leave a connection open that its service has ended, without anything moving on it. The kernel on
/// Linux gives it as long.
const LINGER: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 60 });
/// DNS queries over UDP that wait for their answer. The oldest is forgotten when there are more.
const QUERIES: usize = 1024;
/// How often to look for connections that take too long, and to report the counters.
const SWEEP: Duration = Duration::from_secs(1);
/// How soon to try again when the VM has no room for a frame. There is nothing that says when it has.
const FULL: Duration = Duration::from_millis(1);

/// The network of one VM.
pub struct Stack {
    config: Config,
    link: Link,
    interface: Interface,
    sockets: SocketSet<'static>,
    started: Instant,
    web: Door,
    dns_tcp: Door,
    dns_udp: UnixDatagram,
    dns_socket: SocketHandle,
    /// Who has asked, with the number of the first one.
    queries: (u64, VecDeque<udp::UdpMetadata>),
    denials: UnixDatagram,
    counters: Counters,
    reported: Counters,
    limiter: Limiter,
    connections: BTreeMap<u64, Connection>,
    flows: HashMap<Flow, u64>,
    next_connection: u64,
    next_sweep: Instant,
}

/// Where connections to a service are asked for.
struct Door {
    socket: UnixStream,
    /// The connections that wait for theirs, in the order of the requests. Some may be gone.
    asked: VecDeque<u64>,
}

struct Connection {
    flow: Flow,
    service: Service,
    handle: SocketHandle,
    since: Instant,
    stage: Stage,
}

enum Stage {
    /// The guest has not finished opening it, or it has not been asked for yet.
    Opening,
    /// The session process has been asked for the other half.
    Asked,
    Open(Pipe),
    /// Only the guest has to hear about the end.
    Ending,
}

/// The way to the session process.
struct Pipe {
    stream: UnixStream,
    /// Whether the last look said that something can be read or written. If it is wrong, the next try says so.
    readable: bool,
    writable: bool,
    /// The service has said everything.
    finished: bool,
    /// The service does not read any more. What the guest still says is thrown away.
    deaf: bool,
    /// The service knows that the guest has said everything, or does not want to.
    told: bool,
    /// When something last got to the other side.
    moved: Instant,
}

impl Stack {
    pub fn new(inside: Inside, config: Config) -> Self {
        let started = Instant::now();
        let mut link = Link::new(inside.frames);
        let mut setup = smoltcp::iface::Config::new(EthernetAddress(config.host_mac).into());
        // Decides about sequence numbers. The guest sees them anyway, and nobody else does.
        setup.random_seed = std::process::id().into();
        let mut interface = Interface::new(setup, &mut link, smoltcp::time::Instant::ZERO);
        interface.update_ip_addrs(|addresses| {
            // There is room for one.
            let _ = addresses.push(IpCidr::new(IpAddress::Ipv4(config.host), config.prefix_length));
        });
        // The address the guest wants does not matter: every connection ends here.
        interface.set_any_ip(true);
        let _ = interface.routes_mut().add_default_ipv4_route(config.host);

        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 128], vec![0; BUFFER]);
        let mut dns = udp::Socket::new(buffer(), buffer());
        let _ = dns.bind(53); // fails only for port 0 and a second time
        let mut sockets = SocketSet::new(Vec::new());
        let door = |socket| Door {
            socket,
            asked: VecDeque::new(),
        };
        Self {
            config,
            link,
            interface,
            dns_socket: sockets.add(dns),
            sockets,
            started,
            web: door(inside.web),
            dns_tcp: door(inside.dns_tcp),
            dns_udp: inside.dns_udp,
            queries: (0, VecDeque::new()),
            denials: inside.denials,
            counters: Counters::default(),
            reported: Counters::default(),
            limiter: Limiter::new(started),
            connections: BTreeMap::new(),
            flows: HashMap::new(),
            next_connection: 0,
            next_sweep: started + SWEEP,
        }
    }

    /// Runs until the session process or the VM is gone, which is an error like any other.
    pub fn run(mut self) -> io::Error {
        loop {
            if let Err(e) = self.turn() {
                return e;
            }
        }
    }

    /// Does everything that can be done now, and then waits until there is something again.
    fn turn(&mut self) -> io::Result<()> {
        let busy = self.work()?;
        self.wait(busy)
    }

    /// Returns whether there may be more to do.
    fn work(&mut self) -> io::Result<bool> {
        let mut busy = self.take_frames()?;
        self.take_grants()?;
        self.take_answers()?;
        busy |= self.pump()?;
        self.send();
        self.clean();
        self.sweep();
        Ok(busy)
    }

    fn now(&self) -> smoltcp::time::Instant {
        let elapsed = self.started.elapsed().as_micros();
        smoltcp::time::Instant::from_micros(i64::try_from(elapsed).unwrap_or(i64::MAX))
    }

    /// Returns whether there may be more.
    fn take_frames(&mut self) -> io::Result<bool> {
        let mut frame = [0; MAX_FRAME + 1];
        for _ in 0..FRAMES {
            match self.link.socket().recv(&mut frame) {
                Ok(length) => self.take_frame(&frame[..length]),
                Err(e) if would_block(&e) => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    fn take_frame(&mut self, frame: &[u8]) {
        let mut seen = None;
        match judge(frame, &self.config) {
            Verdict::Pass => {}
            Verdict::Connection { service, flow, opens } => {
                seen = Some(flow);
                if opens && !self.flows.contains_key(&flow) {
                    if self.connections.len() < self.config.connections {
                        self.open(service, flow);
                    } else {
                        // Nobody listens, so the stack refuses it.
                        self.count(Reason::Denied, Denial::of_packet(Reason::Denied, &frame[14..]));
                    }
                }
            }
            Verdict::Refuse(denial) => self.count(denial.reason, Some(denial)),
            Verdict::Drop(reason, denial) => return self.count(reason, denial),
            Verdict::Ignore => return,
        }
        self.link.deliver(frame);
        let now = self.now();
        self.interface
            .poll_ingress_single(now, &mut self.link, &mut self.sockets);
        // Nothing was opened if the packet was broken after all, or a reset came before the connection was there. The
        // socket must not wait for the next packet, which could be for another connection.
        if let Some(id) = seen.and_then(|flow| self.flows.get(&flow).copied())
            && let Some(connection) = self.connections.get(&id)
            && self.sockets.get::<tcp::Socket>(connection.handle).is_listening()
        {
            self.remove(id);
        }
    }

    /// Makes the socket that takes the connection which the next packet opens.
    fn open(&mut self, service: Service, flow: Flow) {
        let buffer = |size| tcp::SocketBuffer::new(vec![0; size]);
        let mut socket = tcp::Socket::new(buffer(WINDOW), buffer(BUFFER));
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(None);
        socket.set_timeout(Some(SILENCE.into()));
        if socket.listen((IpAddress::Ipv4(flow.address), flow.port)).is_err() {
            return; // only for port 0, which the filter refuses
        }
        let id = self.next_connection;
        self.next_connection += 1;
        let connection = Connection {
            flow,
            service,
            handle: self.sockets.add(socket),
            since: Instant::now(),
            stage: Stage::Opening,
        };
        self.connections.insert(id, connection);
        self.flows.insert(flow, id);
    }

    fn remove(&mut self, id: u64) {
        if let Some(connection) = self.connections.remove(&id) {
            self.sockets.remove(connection.handle);
            self.flows.remove(&connection.flow);
        }
    }

    fn count(&mut self, reason: Reason, denial: Option<Denial>) {
        match reason {
            Reason::Denied => self.counters.denied += 1,
            Reason::Spoofed => self.counters.spoofed += 1,
        }
        if denial.is_some() && self.limiter.take(Instant::now()) {
            self.reported = self.counters;
            channel::report(&self.denials, denial, self.counters);
        }
    }

    /// Takes the connections that the session process has made.
    fn take_grants(&mut self) -> io::Result<()> {
        for door in [&mut self.web, &mut self.dns_tcp] {
            loop {
                let stream = match channel::granted(&door.socket) {
                    Ok(stream) => stream,
                    Err(e) if would_block(&e) => break,
                    Err(e) => return Err(e),
                };
                // If the guest has given up in the meantime, the service sees a connection that ends at once.
                let waiting = door.asked.pop_front().and_then(|id| self.connections.get_mut(&id));
                let Some(connection) = waiting else { continue };
                connection.stage = match stream {
                    Some(stream) => Stage::Open(Pipe {
                        stream,
                        readable: true,
                        writable: true,
                        finished: false,
                        deaf: false,
                        told: false,
                        moved: Instant::now(),
                    }),
                    None => {
                        self.sockets.get_mut::<tcp::Socket>(connection.handle).abort();
                        Stage::Ending
                    }
                };
            }
        }
        Ok(())
    }

    /// Passes queries on, and answers back.
    fn take_answers(&mut self) -> io::Result<()> {
        let socket = self.sockets.get_mut::<udp::Socket>(self.dns_socket);
        let (first, askers) = &mut self.queries;
        while let Ok((query, asker)) = socket.recv() {
            if askers.len() == QUERIES {
                askers.pop_front();
                *first += 1;
            }
            channel::ask(&self.dns_udp, *first + askers.len() as u64, query);
            askers.push_back(asker);
        }
        let mut buf = [0; MAX_DATAGRAM];
        loop {
            match channel::answered(&self.dns_udp, &mut buf) {
                Ok(Some((number, answer))) => {
                    let index = number.checked_sub(*first).and_then(|index| usize::try_from(index).ok());
                    if let Some(asker) = index.and_then(|index| askers.get(index)) {
                        // From the address that was asked. If there is no room, the guest asks again.
                        let to = udp::UdpMetadata {
                            endpoint: asker.endpoint,
                            local_address: asker.local_address,
                            meta: Default::default(),
                        };
                        let _ = socket.send_slice(answer, to);
                    }
                }
                Ok(None) => {}
                Err(e) if would_block(&e) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }

    /// Moves what has arrived on the connections. Returns whether anything moved.
    fn pump(&mut self) -> io::Result<bool> {
        let mut moved = false;
        for (&id, connection) in &mut self.connections {
            let socket = self.sockets.get_mut::<tcp::Socket>(connection.handle);
            match &mut connection.stage {
                Stage::Opening if socket.may_send() => {
                    let door = match connection.service {
                        Service::Web => &mut self.web,
                        Service::Dns => &mut self.dns_tcp,
                    };
                    match channel::request(&door.socket) {
                        Ok(()) => {
                            door.asked.push_back(id);
                            connection.stage = Stage::Asked;
                        }
                        // The session process has enough to do. The guest waits.
                        Err(e) if would_block(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
                Stage::Open(pipe) => {
                    if pipe.pump(socket) {
                        pipe.moved = Instant::now();
                        moved = true;
                    }
                }
                _ => {}
            }
        }
        Ok(moved)
    }

    /// Removes the connections that are over. After [`Self::send`], so that the guest has heard the last word.
    fn clean(&mut self) {
        let over = |connection: &Connection| {
            // What the guest has said before the end still has to get to the service.
            if matches!(&connection.stage, Stage::Open(pipe) if !pipe.told) {
                return false;
            }
            let socket = self.sockets.get::<tcp::Socket>(connection.handle);
            match socket.state() {
                // As long as there is another end, it does not know yet.
                tcp::State::Closed => socket.remote_endpoint().is_none(),
                // Waiting would only matter for a lost packet, and then the guest gets a reset for a connection that is
                // over.
                tcp::State::TimeWait => true,
                _ => false,
            }
        };
        let over: Vec<_> = self
            .connections
            .iter()
            .filter(|(_, c)| over(c))
            .map(|(id, _)| *id)
            .collect();
        for id in over {
            self.remove(id);
        }
    }

    /// Gives the VM what is ready for it, as far as it has room.
    fn send(&mut self) {
        use smoltcp::iface::PollResult;

        for _ in 0..FRAMES {
            let now = self.now();
            if self.interface.poll_egress(now, &mut self.link, &mut self.sockets) == PollResult::None {
                break;
            }
        }
    }

    fn sweep(&mut self) {
        let now = Instant::now();
        if now < self.next_sweep {
            return;
        }
        self.next_sweep = now + SWEEP;
        let late: Vec<_> = self
            .connections
            .iter()
            .filter(|(_, connection)| {
                let state = self.sockets.get::<tcp::Socket>(connection.handle).state();
                state == tcp::State::SynReceived && now.duration_since(connection.since) > HANDSHAKE
            })
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            self.remove(id);
        }
        // A program in the guest that never closes its end would keep the place for ever.
        for connection in self.connections.values_mut() {
            if let Stage::Open(pipe) = &connection.stage
                && pipe.finished
                && now.duration_since(pipe.moved) > LINGER
            {
                self.sockets.get_mut::<tcp::Socket>(connection.handle).abort();
                connection.stage = Stage::Ending;
            }
        }
        if self.counters != self.reported {
            self.reported = self.counters;
            channel::report(&self.denials, None, self.counters);
        }
    }

    /// Waits for frames, for the session process and for the time at which the stack has something to do.
    fn wait(&mut self, busy: bool) -> io::Result<()> {
        let full = !self.link.flush();
        let timeout = if busy {
            Duration::ZERO
        } else {
            let now = self.now();
            let next = self.interface.poll_delay(now, &self.sockets).map(Duration::from);
            let next = if full { Some(FULL) } else { next };
            let sweep = self.next_sweep.saturating_duration_since(Instant::now());
            next.map_or(sweep, |next| next.min(sweep))
        };
        let mut waiting = vec![
            PollFd::new(self.link.socket(), PollFlags::IN),
            PollFd::new(&self.web.socket, PollFlags::IN),
            PollFd::new(&self.dns_tcp.socket, PollFlags::IN),
            PollFd::new(&self.dns_udp, PollFlags::IN),
        ];
        let fixed = waiting.len();
        let mut pipes = Vec::new();
        for (&id, connection) in &self.connections {
            let Stage::Open(pipe) = &connection.stage else { continue };
            let socket = self.sockets.get::<tcp::Socket>(connection.handle);
            let mut flags = PollFlags::empty();
            flags.set(PollFlags::IN, !pipe.readable && !pipe.finished && socket.can_send());
            flags.set(PollFlags::OUT, !pipe.writable && socket.can_recv());
            if !flags.is_empty() {
                waiting.push(PollFd::from_borrowed_fd(std::os::fd::AsFd::as_fd(&pipe.stream), flags));
                pipes.push(id);
            }
        }
        let timeout = Timespec {
            tv_sec: 0, // never longer than SWEEP
            tv_nsec: i64::try_from(timeout.as_nanos()).unwrap_or(i64::MAX).min(999_999_999),
        };
        match poll(&mut waiting, Some(&timeout)) {
            Err(rustix::io::Errno::INTR) => return Ok(()),
            other => other?,
        };
        let ready: Vec<_> = waiting[fixed..].iter().map(PollFd::revents).collect();
        for (id, events) in pipes.into_iter().zip(ready) {
            if let Some(Connection {
                stage: Stage::Open(pipe),
                ..
            }) = self.connections.get_mut(&id)
            {
                let ended = events.intersects(PollFlags::HUP | PollFlags::ERR);
                pipe.readable |= ended || events.contains(PollFlags::IN);
                pipe.writable |= ended || events.contains(PollFlags::OUT);
            }
        }
        Ok(())
    }
}

impl Pipe {
    /// Moves what it can in both directions, without waiting. Returns whether anything got to the other side.
    fn pump(&mut self, socket: &mut tcp::Socket<'_>) -> bool {
        let mut moved = false;
        while self.writable && !self.deaf && socket.can_recv() {
            let written = socket.recv(|bytes| match (&self.stream).write(bytes) {
                Ok(length) => (length, Ok(())),
                Err(e) => (0, Err(e)),
            });
            match written {
                Ok(Ok(())) => moved = true,
                Ok(Err(e)) if would_block(&e) => self.writable = false,
                Ok(Err(e)) if e.kind() == ErrorKind::Interrupted => {}
                // The service has closed it without reading everything. What it said before that is still to come, and is
                // often the reason, so this is not the end yet.
                Ok(Err(_)) => (self.deaf, self.told) = (true, true),
                Err(_) => break,
            }
        }
        while self.deaf && socket.can_recv() {
            if socket.recv(|bytes| (bytes.len(), ())).is_err() {
                break;
            }
        }
        // The guest has said everything, and the service has it.
        if !self.told && !socket.may_recv() && !socket.can_recv() {
            self.told = true;
            let _ = self.stream.shutdown(Shutdown::Write);
        }
        while self.readable && !self.finished && socket.can_send() {
            let read = socket.send(|room| match (&self.stream).read(room) {
                Ok(length) => (length, Ok(length)),
                Err(e) => (0, Err(e)),
            });
            match read {
                Ok(Ok(1..)) => moved = true,
                Ok(Err(e)) if would_block(&e) => self.readable = false,
                Ok(Err(e)) if e.kind() == ErrorKind::Interrupted => {}
                // The end. Some systems report an error if the service has closed it with something unread.
                Ok(Ok(0) | Err(_)) => {
                    self.finished = true;
                    socket.close();
                    moved = true;
                }
                Err(_) => break,
            }
        }
        moved
    }
}

fn would_block(e: &io::Error) -> bool {
    e.kind() == ErrorKind::WouldBlock
}

#[cfg(test)]
impl Stack {
    /// One frame, as if the VM had sent it, and everything that follows from it.
    pub fn feed(&mut self, frame: &[u8]) {
        self.take_frame(frame);
        self.take_grants().expect("the session process is there");
        self.take_answers().expect("the session process is there");
        self.pump().expect("the session process is there");
        self.send();
        self.clean();
    }

    /// One turn with the frames that the VM has sent, without waiting for more.
    pub fn turn_once(&mut self) {
        self.work().expect("the session process and the VM are there");
        self.wait(true).expect("the session process and the VM are there");
    }

    pub fn connections(&self) -> usize {
        self.connections.len()
    }

    pub fn counters(&self) -> Counters {
        self.counters
    }

    pub fn flows(&self) -> impl Iterator<Item = &Flow> {
        self.flows.keys()
    }
}
