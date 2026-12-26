//! PROOF OF CONCEPT. VMs from a small privileged process: its side ([`serve`]) and the side of an unprivileged session
//! ([`Service`]). One connection is one VM. A request is 24 bytes of numbers; an answer is 24 bytes, open files, and a
//! line of text if something failed.

use std::fs::{self, File, Permissions, TryLockError};
use std::io::{self, IoSlice, IoSliceMut, Read, Seek, SeekFrom, Write};
use std::mem::MaybeUninit;
use std::net::{TcpListener, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
    recvmsg, sendmsg,
};

use crate::error::Context;
use crate::{Counters, Denials, Error, Host, HostConfig, NewVm, Prepared, Result, Sockets, Vm, VmSpec, vsock};

const PREPARE: u64 = 1;
const BOOT: u64 = 2;
const CONNECT: u64 = 3;
const COUNTERS: u64 = 4;

/// What one user gets.
const MAX_VMS: usize = 4;
const MAX_VCPUS: u64 = 8;
const MAX_MEMORY_MIB: u64 = 16 << 10;
const MAX_DISK: u64 = 80 << 30;
/// How long a client may take for its first request.
const PATIENCE: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_FILES: usize = 6;
const MESSAGE: usize = 24;

fn send(stream: &UnixStream, words: [u64; 3], files: &[BorrowedFd<'_>], text: &[u8]) -> io::Result<()> {
    let mut bytes = [0; MESSAGE];
    for (chunk, word) in bytes.chunks_exact_mut(8).zip(words) {
        chunk.copy_from_slice(&word.to_ne_bytes());
    }
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FILES))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !files.is_empty() && !control.push(SendAncillaryMessage::ScmRights(files)) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let sent = sendmsg(stream, &[IoSlice::new(&bytes)], &mut control, SendFlags::NOSIGNAL)?;
    let mut stream = stream;
    stream.write_all(&bytes[sent..])?;
    stream.write_all(text)
}

/// `None` when the other side has closed the connection.
fn receive(stream: &UnixStream) -> io::Result<Option<([u64; 3], Vec<OwnedFd>)>> {
    let mut bytes = [0; MESSAGE];
    let mut files = Vec::new();
    let mut have = 0;
    while have < MESSAGE {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FILES))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let got = recvmsg(
            stream,
            &mut [IoSliceMut::new(&mut bytes[have..])],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )?;
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(more) = message {
                files.extend(more);
            }
        }
        if files.len() > MAX_FILES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        match got.bytes {
            0 if have == 0 => return Ok(None),
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => have += n,
        }
    }
    let word = |i: usize| {
        let mut word = [0; 8];
        word.copy_from_slice(&bytes[i * 8..][..8]);
        u64::from_ne_bytes(word)
    };
    Ok(Some(([word(0), word(1), word(2)], files)))
}

// ---- the privileged side ----

/// One of the user's places for a VM, until it is dropped.
fn place(uid: u32) -> io::Result<File> {
    // `/run/moat` is root's alone (see slot.rs).
    let dir = Path::new("/run/moat/users").join(uid.to_string());
    fs::create_dir_all(&dir)?;
    fs::set_permissions("/run/moat", Permissions::from_mode(0o700))?;
    for i in 0..MAX_VMS {
        let mut options = File::options();
        let options = options.write(true).create(true).truncate(false).mode(0o600);
        let lock = options.open(dir.join(i.to_string()))?;
        match lock.try_lock() {
            Ok(()) => return Ok(lock),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
    Err(io::Error::other(format!("you have {MAX_VMS} VMs already")))
}

/// Copies the user's image into a new file of ours. The user has opened it, so this reads nothing they cannot read,
/// and they never get a way to write to (or to enlarge) the disk of the VM.
fn take_disk(image: OwnedFd, to: &Path) -> io::Result<()> {
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_owned());
    let image = File::from(image);
    let metadata = image.metadata()?;
    if !metadata.is_file() {
        return Err(bad("the image is not a regular file"));
    }
    let size = metadata.size();
    if !(1 << 20..=MAX_DISK).contains(&size) {
        return Err(bad("the image is too small or too large"));
    }
    let out = File::options().write(true).create_new(true).mode(0o600).open(to)?;
    if rustix::fs::ioctl_ficlone(&out, &image).is_ok() {
        // The file may have grown since.
        return out.set_len(size);
    }
    out.set_len(size)?;
    let mut at = 0;
    while at < size {
        let start = match rustix::fs::seek(&image, rustix::fs::SeekFrom::Data(at)) {
            Err(rustix::io::Errno::NXIO) => break,
            other => other?,
        };
        at = rustix::fs::seek(&image, rustix::fs::SeekFrom::Hole(start))?.min(size);
        if start >= at {
            break;
        }
        (&image).seek(SeekFrom::Start(start))?;
        (&out).seek(SeekFrom::Start(start))?;
        io::copy(&mut (&image).take(at - start), &mut &out)?;
    }
    Ok(())
}

enum State {
    New,
    Prepared(Prepared),
    Running(Vm),
    Gone,
}

/// Serves one connection: makes at most one VM and ends it when the client goes away.
pub fn serve(stream: UnixStream, config: HostConfig) -> Result<()> {
    let peer = rustix::net::sockopt::socket_peercred(&stream).context(|| "who is there".to_owned())?;
    let uid = peer.uid.as_raw();
    let io = |e| Error::Io {
        what: format!("user {uid}"),
        source: e,
    };
    let refuse = |e: &dyn std::fmt::Display| {
        let text = e.to_string();
        send(&stream, [1, text.len() as u64, 0], &[], text.as_bytes()).map_err(io)
    };
    stream.set_read_timeout(Some(PATIENCE)).map_err(io)?;
    stream.set_write_timeout(Some(PATIENCE)).map_err(io)?;
    let _place = match place(uid) {
        Ok(place) => place,
        Err(e) => return refuse(&e),
    };
    let mut state = State::New;
    while let Some(([what, a, b], mut files)) = receive(&stream).map_err(io)? {
        stream.set_read_timeout(None).map_err(io)?;
        state = match (what, state) {
            (PREPARE, State::New) if files.len() == 1 => {
                let made = files
                    .pop()
                    .ok_or_else(|| Error::Invalid("no image".to_owned()))
                    .and_then(|image| prepare(&config, a, b, image));
                match made {
                    Ok(NewVm { vm, sockets, denials }) => {
                        let files = [
                            sockets.http.as_fd(),
                            sockets.https.as_fd(),
                            sockets.proxy.as_fd(),
                            sockets.dns_udp.as_fd(),
                            sockets.dns_tcp.as_fd(),
                            denials.as_fd(),
                        ];
                        send(&stream, [0; 3], &files, &[]).map_err(io)?;
                        State::Prepared(vm)
                    }
                    Err(e) => return refuse(&e),
                }
            }
            (BOOT, State::Prepared(vm)) => match vm.boot() {
                Ok(vm) => {
                    send(&stream, [0; 3], &[], &[]).map_err(io)?;
                    State::Running(vm)
                }
                Err(e) => return refuse(&e),
            },
            (CONNECT, State::Running(vm)) => {
                match vm.connect_raw() {
                    // The handshake is up to the client: nothing the guest sends is read here.
                    Ok(guest) => send(&stream, [0; 3], &[guest.as_fd()], &[]).map_err(io)?,
                    Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                        send(&stream, [2, 0, 0], &[], &[]).map_err(io)?;
                    }
                    Err(e) => refuse(&e)?,
                }
                State::Running(vm)
            }
            (COUNTERS, State::Running(vm)) => {
                match vm.counters() {
                    Ok(c) => send(&stream, [0, c.denied, c.spoofed], &[], &[]).map_err(io)?,
                    Err(e) => refuse(&e)?,
                }
                State::Running(vm)
            }
            _ => return refuse(&"this request makes no sense here"),
        };
    }
    drop(std::mem::replace(&mut state, State::Gone));
    Ok(())
}

fn prepare(config: &HostConfig, vcpus: u64, memory_mib: u64, image: OwnedFd) -> Result<NewVm> {
    if !(1..=MAX_VCPUS).contains(&vcpus) || !(128..=MAX_MEMORY_MIB).contains(&memory_mib) {
        return Err(Error::Invalid(format!(
            "a VM has 1 to {MAX_VCPUS} CPUs and 128 to {MAX_MEMORY_MIB} MiB of memory"
        )));
    }
    let host = Host::open(config.clone())?;
    let disk = config.dir.join(format!("new-{}", std::process::id()));
    let _ = fs::remove_file(&disk);
    let made = take_disk(image, &disk)
        .context(|| "copy the image".to_owned())
        .and_then(|()| {
            let mut spec = VmSpec::new(&disk);
            // Both are in range.
            spec.vcpus = vcpus as u8;
            spec.memory_mib = memory_mib as u32;
            host.prepare(&spec)
        });
    let _ = fs::remove_file(&disk);
    made
}

// ---- the unprivileged side ----

/// A VM that a [`serve`] on the other side of the connection holds for this process. It ends when this is dropped.
#[derive(Debug)]
pub struct Service {
    stream: Mutex<UnixStream>,
}

impl Service {
    /// Asks for a VM that boots a copy of `image`.
    pub fn prepare(socket: &Path, image: &File, vcpus: u8, memory_mib: u32) -> Result<(Self, Sockets, Denials)> {
        let stream = UnixStream::connect(socket).context(|| format!("moat-vmd at {}", socket.display()))?;
        let service = Self {
            stream: Mutex::new(stream),
        };
        let words = [PREPARE, vcpus.into(), memory_mib.into()];
        let (_, files) = service
            .call(words, &[image.as_fd()])
            .context(|| "moat-vmd".to_owned())?;
        let Ok([http, https, proxy, dns_udp, dns_tcp, denials]) = <[OwnedFd; 6]>::try_from(files) else {
            return Err(Error::Invalid("moat-vmd gave the wrong files".to_owned()));
        };
        let sockets = Sockets {
            http: TcpListener::from(http),
            https: TcpListener::from(https),
            proxy: TcpListener::from(proxy),
            dns_udp: UdpSocket::from(dns_udp),
            dns_tcp: TcpListener::from(dns_tcp),
        };
        Ok((service, sockets, Denials::from(denials)))
    }

    pub fn boot(&self) -> Result<()> {
        self.call([BOOT, 0, 0], &[]).map(drop).context(|| "moat-vmd".to_owned())
    }

    /// See [`Vm::connect`].
    pub fn connect(&self, port: u32) -> io::Result<UnixStream> {
        let (_, mut files) = self.call([CONNECT, 0, 0], &[])?;
        let mut stream = UnixStream::from(files.pop().ok_or(io::ErrorKind::InvalidData)?);
        stream.set_read_timeout(Some(CONNECT_TIMEOUT))?;
        stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
        vsock::handshake(&mut stream, port, Instant::now() + CONNECT_TIMEOUT)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        Ok(stream)
    }

    pub fn counters(&self) -> io::Result<Counters> {
        let ([_, denied, spoofed], _) = self.call([COUNTERS, 0, 0], &[])?;
        Ok(Counters { denied, spoofed })
    }

    /// Ends the VM and waits until the other side has cleaned up.
    pub fn kill(self) -> Result<()> {
        let stream = self.stream.into_inner().unwrap_or_else(|e| e.into_inner());
        stream
            .shutdown(std::net::Shutdown::Write)
            .and_then(|()| (&stream).read(&mut [0]))
            .map(drop)
            .context(|| "end the VM".to_owned())
    }

    fn call(&self, words: [u64; 3], files: &[BorrowedFd<'_>]) -> io::Result<([u64; 3], Vec<OwnedFd>)> {
        let stream = self.stream.lock().unwrap_or_else(|e| e.into_inner());
        send(&stream, words, files, &[])?;
        let (words, files) = receive(&stream)?.ok_or(io::ErrorKind::UnexpectedEof)?;
        match words[0] {
            0 => Ok((words, files)),
            2 => Err(io::Error::new(io::ErrorKind::ConnectionRefused, "the VM is not up yet")),
            _ => {
                let mut text = String::new();
                (&*stream).take(words[1].min(4096)).read_to_string(&mut text)?;
                Err(io::Error::other(text))
            }
        }
    }
}
