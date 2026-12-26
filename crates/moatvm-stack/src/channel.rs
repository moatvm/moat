//! What goes between the session process and the network process.
//!
//! The session process makes all sockets and keeps one end of each. **It takes no descriptors from the other side**, only
//! bytes: whoever has taken over the network process could keep a copy of what it passes on, and make reads of the
//! session process block, for example. So for a connection the network process asks with one byte, and the session
//! process makes a pair of sockets and gives one of them away.

use std::future::pending;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::time::{Duration, Instant};

use moatvm_log::PacketReason as Reason;
use moatvm_net::{Counters, Datagrams, Denial, Listener};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
    recvmsg, sendmsg, sockopt,
};
use tokio::io::AsyncReadExt;

use crate::limit::Limiter;

/// The number in front of a DNS query, which its answer repeats.
const NUMBER: usize = 8;
/// Longer than any query or answer in one frame.
pub const MAX_DATAGRAM: usize = 2048;
/// How many denials [`Denials::next`] returns at most.
const MAX_DENIALS: usize = 100;

/// The end of the network process.
#[derive(Debug)]
pub struct Inside {
    /// Ethernet frames, from and to the VM.
    pub(crate) frames: UnixDatagram,
    pub(crate) web: UnixStream,
    pub(crate) dns_tcp: UnixStream,
    pub(crate) dns_udp: UnixDatagram,
    pub(crate) denials: UnixDatagram,
}

/// The end of the session process.
#[derive(Debug)]
pub struct Outside {
    web: UnixStream,
    dns_tcp: UnixStream,
    dns_udp: UnixDatagram,
    denials: UnixDatagram,
}

/// What the guest can reach, for the proxy and the resolver, and what was denied.
#[derive(Debug)]
pub struct Services {
    /// Connections for the proxy.
    pub web: Connections,
    /// Connections for the resolver.
    pub dns_tcp: Connections,
    /// Queries for the resolver.
    pub dns_udp: Queries,
    pub denials: Denials,
}

/// Two connected sockets for Ethernet frames, one for the VM and one for [`channel`]. They hold some hundred frames.
pub fn frame_sockets() -> io::Result<(UnixDatagram, UnixDatagram)> {
    let (vm, stack) = UnixDatagram::pair()?;
    for socket in [&vm, &stack] {
        // Virtualization.framework wants more room for receiving than for sending.
        sockopt::set_socket_send_buffer_size(socket, 512 << 10)?;
        sockopt::set_socket_recv_buffer_size(socket, 2 << 20)?;
    }
    Ok((vm, stack))
}

/// The sockets between the two processes. `frames` is the network's end of [`frame_sockets`].
pub fn channel(frames: UnixDatagram) -> io::Result<(Inside, Outside)> {
    let ((web, web_out), (dns_tcp, dns_tcp_out)) = (UnixStream::pair()?, UnixStream::pair()?);
    let ((dns_udp, dns_udp_out), (denials, denials_out)) = (UnixDatagram::pair()?, UnixDatagram::pair()?);
    for socket in [&web, &web_out, &dns_tcp, &dns_tcp_out] {
        socket.set_nonblocking(true)?;
    }
    for socket in [&frames, &dns_udp, &dns_udp_out, &denials, &denials_out] {
        socket.set_nonblocking(true)?;
    }
    let inside = Inside {
        frames,
        web,
        dns_tcp,
        dns_udp,
        denials,
    };
    let outside = Outside {
        web: web_out,
        dns_tcp: dns_tcp_out,
        dns_udp: dns_udp_out,
        denials: denials_out,
    };
    Ok((inside, outside))
}

impl Inside {
    /// The descriptors in a fixed order, for starting the network process with them.
    pub fn into_descriptors(self) -> [OwnedFd; 5] {
        let Self {
            frames,
            web,
            dns_tcp,
            dns_udp,
            denials,
        } = self;
        [
            frames.into(),
            web.into(),
            dns_tcp.into(),
            dns_udp.into(),
            denials.into(),
        ]
    }

    /// The other way around, in the network process.
    pub fn from_descriptors([frames, web, dns_tcp, dns_udp, denials]: [OwnedFd; 5]) -> Self {
        Self {
            frames: frames.into(),
            web: web.into(),
            dns_tcp: dns_tcp.into(),
            dns_udp: dns_udp.into(),
            denials: denials.into(),
        }
    }
}

impl Outside {
    /// Has to be called in the context of a tokio runtime.
    pub fn into_services(self) -> io::Result<Services> {
        Ok(Services {
            web: Connections::new(self.web)?,
            dns_tcp: Connections::new(self.dns_tcp)?,
            dns_udp: Queries {
                socket: tokio::net::UnixDatagram::from_std(self.dns_udp)?,
                over: false,
            },
            denials: Denials {
                socket: self.denials,
                counters: Counters::default(),
                limiter: Limiter::new(Instant::now()),
            },
        })
    }
}

/// The connections of the guest to one service.
#[derive(Debug)]
pub struct Connections {
    socket: tokio::net::UnixStream,
    /// The connection on its way to the network process, and the end that was sent there. **It stays open until the
    /// other side says that it has it:** macOS throws away what is in a socket that is on its way to another process
    /// and that nobody else has open, so a service that answers and closes at once would have said nothing.
    handing: Option<(tokio::net::UnixStream, UnixStream)>,
    /// The network process has gone, or broke the rules. There will be no more connections.
    over: bool,
}

impl Connections {
    fn new(socket: UnixStream) -> io::Result<Self> {
        Ok(Self {
            socket: tokio::net::UnixStream::from_std(socket)?,
            handing: None,
            over: false,
        })
    }
}

impl Listener for Connections {
    type Connection = tokio::net::UnixStream;

    async fn accept(&mut self) -> io::Result<Self::Connection> {
        loop {
            if let Some((ours, _)) = &mut self.handing {
                // One that does not take its connection gets no other.
                let taken = ours.read(&mut [0]).await;
                if let Some((ours, _)) = self.handing.take()
                    && matches!(taken, Ok(1))
                {
                    return Ok(ours);
                }
            }
            // What is asked does not matter, only that it is one byte.
            if self.over || !matches!(self.socket.read(&mut [0]).await, Ok(1)) {
                self.over = true;
                return pending().await;
            }
            let made = UnixStream::pair().and_then(|(ours, theirs)| {
                ours.set_nonblocking(true)?;
                theirs.set_nonblocking(true)?;
                Ok((tokio::net::UnixStream::from_std(ours)?, theirs))
            });
            // Every request is answered, also if there are no descriptors left: the other side counts on the order.
            if grant(self.socket.as_fd(), made.as_ref().ok().map(|(_, theirs)| theirs)).is_err() {
                // It does not read its answers.
                self.over = true;
                continue;
            }
            self.handing = Some(made?);
        }
    }
}

/// Answers a request for a connection, with one or without.
fn grant(to: impl AsFd, connection: Option<&UnixStream>) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    let descriptors = connection.map(|connection| [connection.as_fd()]);
    if let Some(descriptors) = &descriptors {
        ancillary.push(SendAncillaryMessage::ScmRights(descriptors));
    }
    sendmsg(to, &[IoSlice::new(&[0])], &mut ancillary, SendFlags::empty())?;
    Ok(())
}

/// Asks for a connection. The answers come in the order of the requests, see [`granted`].
pub fn request(to: &UnixStream) -> io::Result<()> {
    rustix::net::send(to, &[0], SendFlags::empty())?;
    Ok(())
}

/// The answer to the oldest request: a connection, or none if the session process could not make one. Says on the
/// connection that it has arrived, with one byte.
pub fn granted(from: &UnixStream) -> io::Result<Option<UnixStream>> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let received = recvmsg(
        from,
        &mut [IoSliceMut::new(&mut [0])],
        &mut ancillary,
        RecvFlags::empty(),
    )?;
    if received.bytes == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let descriptor = ancillary.drain().find_map(|message| match message {
        RecvAncillaryMessage::ScmRights(mut descriptors) => descriptors.next(),
        _ => None,
    });
    let connection = descriptor.map(UnixStream::from);
    if let Some(connection) = &connection {
        // There is room for the first byte. If the other end is closed, reading says so.
        let _ = rustix::net::send(connection, &[0], SendFlags::empty());
    }
    Ok(connection)
}

/// The DNS queries of the guest over UDP.
#[derive(Debug)]
pub struct Queries {
    socket: tokio::net::UnixDatagram,
    over: bool,
}

impl Datagrams for Queries {
    type Peer = [u8; NUMBER];

    async fn receive(&mut self, buf: &mut [u8]) -> io::Result<(usize, Self::Peer)> {
        let mut message = [0; MAX_DATAGRAM];
        loop {
            if self.over {
                return pending().await;
            }
            let Ok(length) = self.socket.recv(&mut message).await else {
                self.over = true;
                continue;
            };
            let Some((number, query)) = message[..length].split_first_chunk() else {
                continue;
            };
            let length = query.len().min(buf.len());
            buf[..length].copy_from_slice(&query[..length]);
            return Ok((length, *number));
        }
    }

    fn answer(&mut self, message: &[u8], to: Self::Peer) {
        // The socket does not block. Not `try_send`, which fails as long as tokio does not know that there is room.
        let _ = rustix::net::send(&self.socket, &[&to, message].concat(), SendFlags::empty());
    }
}

/// Sends a query with its number, if there is room.
pub fn ask(to: &UnixDatagram, number: u64, query: &[u8]) {
    let _ = to.send(&[&number.to_be_bytes(), query].concat());
}

/// The next answer and the number of its query, in `buf`.
pub fn answered<'a>(from: &UnixDatagram, buf: &'a mut [u8]) -> io::Result<Option<(u64, &'a [u8])>> {
    let length = from.recv(buf)?;
    Ok(buf[..length]
        .split_first_chunk()
        .map(|(number, answer)| (u64::from_be_bytes(*number), answer)))
}

/// What the filter has stopped.
#[derive(Debug)]
pub struct Denials {
    socket: UnixDatagram,
    counters: Counters,
    limiter: Limiter,
}

impl Denials {
    /// Waits for denials, at most `timeout`. An error means that there will be no more.
    ///
    /// The network process limits how many it sends. That is done once more here, for one that has been taken over.
    pub fn next(&mut self, timeout: Duration) -> io::Result<Vec<Denial>> {
        let mut out = Vec::new();
        let mut buf = [0; RECORD + 1];
        for received in 0..MAX_DENIALS {
            let length = match self.socket.recv(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if received > 0 || !wait_readable(&self.socket, timeout)? {
                        break;
                    }
                    continue;
                }
                other => other?,
            };
            let Some((denial, counters)) = decode(&buf[..length]) else {
                continue;
            };
            // Whatever the other side says, they do not count down.
            self.counters.denied = self.counters.denied.max(counters.denied);
            self.counters.spoofed = self.counters.spoofed.max(counters.spoofed);
            out.extend(denial.filter(|_| self.limiter.take(Instant::now())));
        }
        Ok(out)
    }

    /// How many packets were stopped, as far as it is known.
    pub fn counters(&self) -> Counters {
        self.counters
    }
}

fn wait_readable(socket: &UnixDatagram, timeout: Duration) -> io::Result<bool> {
    let timeout = Timespec {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(timeout.subsec_nanos()),
    };
    match poll(&mut [PollFd::new(socket, PollFlags::IN)], Some(&timeout)) {
        Err(rustix::io::Errno::INTR) => Ok(false),
        other => Ok(other? > 0),
    }
}

/// The size of a record: what it is, protocol, whether there is a port, one byte of nothing, the addresses, the port, two
/// bytes of nothing and the two counters.
const RECORD: usize = 32;

/// Reports the counters, and with them maybe a denial. If there is no room, it is lost; the next one has the counters.
pub fn report(to: &UnixDatagram, denial: Option<Denial>, counters: Counters) {
    let mut record = [0; RECORD];
    if let Some(denial) = denial {
        record[0] = match denial.reason {
            Reason::Denied => 1,
            Reason::Spoofed => 2,
        };
        record[1] = denial.protocol;
        record[2] = u8::from(denial.port.is_some());
        record[4..8].copy_from_slice(&denial.source.octets());
        record[8..12].copy_from_slice(&denial.destination.octets());
        record[12..14].copy_from_slice(&denial.port.unwrap_or_default().to_be_bytes());
    }
    record[16..24].copy_from_slice(&counters.denied.to_be_bytes());
    record[24..].copy_from_slice(&counters.spoofed.to_be_bytes());
    let _ = to.send(&record);
}

/// `None` if it is not a record.
fn decode(record: &[u8]) -> Option<(Option<Denial>, Counters)> {
    let record: &[u8; RECORD] = record.try_into().ok()?;
    let mut rest = &record[4..];
    let mut take = |length: usize| {
        let (field, after) = rest.split_at(length);
        rest = after;
        field.iter().fold(0, |number, byte| number << 8 | u64::from(*byte))
    };
    let mut address = || Ipv4Addr::from_bits(take(4) as u32);
    let (source, destination) = (address(), address());
    let (port, _, denied, spoofed) = (take(2) as u16, take(2), take(8), take(8));
    let reason = match record[0] {
        0 => None,
        1 => Some(Reason::Denied),
        2 => Some(Reason::Spoofed),
        _ => return None,
    };
    let denial = reason.map(|reason| Denial {
        reason,
        protocol: record[1],
        source,
        destination,
        port: (record[2] == 1).then_some(port),
    });
    Some((denial, Counters { denied, spoofed }))
}
