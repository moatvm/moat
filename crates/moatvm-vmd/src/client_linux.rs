//! The side of the session, which needs no rights but to connect to `moat-vmd`.

use std::fs::File;
use std::io::{self, PipeReader};
use std::net::{TcpListener, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use moatvm_vm::{Counters, Denials, Error, Forgotten, Result, Sockets, Usage};
use rustix::fs::Access;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};

use crate::wire::{Answer, Request};

/// What a VM shall be like.
#[derive(Clone, Copy, Debug)]
pub struct Size {
    pub vcpus: u8,
    pub memory_mib: u32,
}

/// What [`prepare`] returns.
#[derive(Debug)]
pub struct NewVm {
    /// The VM, not started yet.
    pub vm: Prepared,
    /// What the guest can connect to.
    pub sockets: Sockets,
    /// What the firewall stops.
    pub denials: Denials,
    /// What the VM takes from this machine.
    pub usage: Usage,
    /// Nothing is ever written to it. When it closes, `moat-vmd` has to end or has ended: the session has about a minute
    /// to fetch what it needs from the VM.
    pub notice: PipeReader,
    /// Whether the VM has the disk that was asked for. Another VM can have it.
    pub kept: bool,
}

/// Checks that `moat-vmd` listens at `socket` and that this user may connect. The error says what to do about it.
pub fn check(socket: &Path) -> Result<()> {
    let at = socket.display();
    rustix::fs::access(socket, Access::WRITE_OK).map_err(|e| match e {
        rustix::io::Errno::NOENT => Error::Unsupported(format!(
            "microVMs need the service moat-vmd, and there is no {at}. In the directory with Moat's source: \
             sudo make install"
        )),
        rustix::io::Errno::ACCESS => Error::Unsupported(format!(
            "microVMs come from the service moat-vmd, and only members of the group moat may use {at}: \
             sudo usermod -aG moat \"$USER\", then sign in again"
        )),
        e => Error::Io {
            what: format!("moat-vmd at {at}"),
            source: e.into(),
        },
    })
}

/// Asks for everything a VM needs, without starting it. It boots from a copy of `image`, and `session` is a number for
/// its host name, below 2^24.
///
/// `kept` is the number of a disk, not 0, that VMs of this user pass on to each other. In the guest it is `/dev/vdc`.
pub fn prepare(socket: &Path, size: Size, session: u32, image: &File, kept: Option<u64>) -> Result<NewVm> {
    check(socket)?;
    let context = |source| Error::Io {
        what: "moat-vmd".to_owned(),
        source,
    };
    let connection = dial(socket).map_err(context)?;
    let connection = Connection(Mutex::new(connection));
    let request = Request::Prepare {
        vcpus: size.vcpus.into(),
        memory_mib: size.memory_mib.into(),
        session: session.into(),
        kept: kept.unwrap_or(0),
    };
    let ([kept, _], files) = connection.ask(request, &[image.as_fd()]).map_err(context)?;
    let Ok([http, https, proxy, dns_udp, dns_tcp, denials, cpu, memory, notice]) = <[OwnedFd; 9]>::try_from(files)
    else {
        return Err(context(io::ErrorKind::InvalidData.into()));
    };
    Ok(NewVm {
        vm: Prepared(connection),
        sockets: Sockets {
            http: TcpListener::from(http),
            https: TcpListener::from(https),
            proxy: TcpListener::from(proxy),
            dns_udp: UdpSocket::from(dns_udp),
            dns_tcp: TcpListener::from(dns_tcp),
        },
        denials: Denials::from(denials),
        usage: Usage {
            cpu: cpu.into(),
            memory: memory.into(),
        },
        notice: PipeReader::from(notice),
        kept: kept != 0,
    })
}

/// Removes the copies of images that `moat-vmd` keeps for this user. The next VM needs a new one.
pub fn forget(socket: &Path) -> Result<Forgotten> {
    check(socket)?;
    let context = |source| Error::Io {
        what: "moat-vmd".to_owned(),
        source,
    };
    let connection = Connection(Mutex::new(dial(socket).map_err(context)?));
    let ([copies, freed], _) = connection.ask(Request::Forget, &[]).map_err(context)?;
    Ok(Forgotten { copies, freed })
}

/// Removes the disk with this number that VMs of this user pass on to each other, and returns whether there was one.
pub fn forget_kept(socket: &Path, number: u64) -> Result<bool> {
    check(socket)?;
    let context = |source| Error::Io {
        what: "moat-vmd".to_owned(),
        source,
    };
    let connection = Connection(Mutex::new(dial(socket).map_err(context)?));
    let ([removed, _], _) = connection.ask(Request::ForgetKept(number), &[]).map_err(context)?;
    Ok(removed != 0)
}

fn dial(socket: &Path) -> io::Result<OwnedFd> {
    let connection = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
    connect(&connection, &SocketAddrUnix::new(socket)?)?;
    Ok(connection)
}

/// The VM ends when this is closed.
#[derive(Debug)]
struct Connection(Mutex<OwnedFd>);

impl Connection {
    fn ask(&self, request: Request, files: &[BorrowedFd<'_>]) -> io::Result<([u64; 2], Vec<OwnedFd>)> {
        let connection = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let sent = match request.send(&*connection, files) {
            // Whoever refuses at once may have closed the connection already, but has said why.
            Err(e) if !matches!(e.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset) => return Err(e),
            sent => sent,
        };
        match (Answer::receive(&*connection), sent) {
            (Ok((Answer::Done(a, b), files)), _) => Ok(([a, b], files)),
            (Ok((Answer::Failed(text), _)), _) => Err(io::Error::other(text)),
            (Ok((Answer::Refused, _)), _) => {
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, "the VM is not up yet"))
            }
            (Err(e), Ok(())) | (Err(_), Err(e)) => Err(e),
        }
    }
}

/// A VM that has everything but a running Firecracker. It is gone when this is dropped.
#[derive(Debug)]
pub struct Prepared(Connection);

impl Prepared {
    /// Starts Firecracker. Returns when the guest begins to boot.
    pub fn boot(self) -> Result<Vm> {
        self.0.ask(Request::Boot, &[]).map_err(|source| Error::Io {
            what: "start the VM".to_owned(),
            source,
        })?;
        Ok(Vm(self.0))
    }
}

/// A running VM. It ends when this is dropped or when this process ends.
#[derive(Debug)]
pub struct Vm(Connection);

impl Vm {
    /// Connects to a vsock port in the guest, like [`moatvm_vm::Vm::connect`].
    pub fn connect(&self, port: u32) -> io::Result<UnixStream> {
        let (_, files) = self.0.ask(Request::Connect, &[])?;
        let device = files.into_iter().next().ok_or(io::ErrorKind::InvalidData)?;
        moatvm_vm::connect_port(device.into(), port)
    }

    /// How many packets the firewall has stopped so far.
    pub fn counters(&self) -> io::Result<Counters> {
        let ([denied, spoofed], _) = self.0.ask(Request::Counters, &[])?;
        Ok(Counters { denied, spoofed })
    }

    /// Ends the VM and waits until everything it had is removed.
    pub fn kill(self) -> Result<()> {
        self.0.ask(Request::End, &[]).map(drop).map_err(|source| Error::Io {
            what: "end the VM".to_owned(),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_service_is_explained() {
        let socket = std::env::temp_dir().join("moat-vmd-that-is-not-there");
        let error = check(&socket).expect_err("nobody listens").to_string();
        assert!(error.contains("make install"), "{error}");
    }

    #[test]
    fn a_refusal_arrives_although_the_connection_is_closed() {
        let flags = SocketFlags::CLOEXEC;
        let (ours, theirs) =
            rustix::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).expect("a pair");
        Answer::Failed("no place is left".to_owned())
            .send(&theirs, &[])
            .expect("send");
        // Something it has not read makes the kernel say that the connection was reset.
        Request::End.send(&ours, &[]).expect("send");
        drop(theirs);
        let error = Connection(Mutex::new(ours))
            .ask(Request::Boot, &[])
            .expect_err("refused");
        assert_eq!(error.to_string(), "no place is left");
    }

    /// There is no answer to wait for then. The kernel refuses, for example, when the user has too many files under way.
    #[test]
    fn a_request_that_cannot_be_sent_is_an_error_at_once() {
        let flags = SocketFlags::CLOEXEC;
        let (ours, _theirs) =
            rustix::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).expect("a pair");
        let connection = Connection(Mutex::new(ours));
        let null = File::open("/dev/null").expect("open");
        let error = connection
            .ask(Request::Boot, &[null.as_fd(); 20])
            .expect_err("more files than a message has room for");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
