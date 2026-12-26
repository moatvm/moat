//! Runs one program for the host: its streams, its terminal, its end.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, PipeReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, fchown};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use moatvm_proto::frame::{self, Kind, MAX_DATA};
use moatvm_proto::{Error, Reply, WinSize};
use nix::errno::Errno;
use nix::fcntl::{self, FcntlArg, OFlag};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::pty;
use nix::unistd::Uid;

use crate::processes::{Processes, Started};
use crate::resolve::Program;
use crate::sys;

/// After the program has ended its output goes on until it is quiet for this long…
const QUIET: Duration = Duration::from_millis(100);
/// …but no longer than this, if something it left behind keeps writing.
const DRAIN: Duration = Duration::from_secs(2);

/// Tells poll to look for a connection closed by the host. On vsock POLLHUP comes only after everything was read.
const HOST_GONE: PollFlags = PollFlags::from_bits_retain(nix::libc::POLLRDHUP);

/// The init's ends of a program's streams.
struct Streams {
    stdin: File,
    outputs: Vec<(Kind, File)>,
}

/// Starts `program`, reports it on `stream` and serves the connection until the program has ended.
pub fn serve(stream: &UnixStream, processes: &Processes, program: &Program, tty: Option<WinSize>) -> Result<(), Error> {
    // Closing one end tells every pump, through poll, that the program has ended.
    let (ended, running) = io::pipe()?;
    let (started, streams) = match start(processes, program, tty) {
        Ok(started) => started,
        Err(message) => return frame::send(stream, &Reply::Error { message }),
    };
    let id = started.id;
    if let Err(err) = frame::send(stream, &Reply::Started { process: id }) {
        processes.kill(id);
        return Err(err);
    }
    let Streams { stdin, outputs } = streams;
    // Standard output and standard error share the connection; a frame is written in one piece.
    let writer = Mutex::new(stream);
    thread::scope(|scope| {
        scope.spawn(|| {
            feed(stream, stdin, tty.is_some());
            // Either the host is gone, or the program has ended and this does nothing.
            processes.kill(id);
        });
        let exit = thread::scope(|pumps| {
            for (kind, from) in outputs {
                let (writer, ended) = (&writer, &ended);
                pumps.spawn(move || pump(from, kind, writer, ended));
            }
            let exit = started.exited.recv();
            drop(running);
            exit
        });
        let sent = match exit {
            Ok(exit) => frame::send(stream, &exit),
            Err(_) => Err(Error::Closed),
        };
        // Ends feed, which waits for the host.
        let _ = stream.shutdown(Shutdown::Both);
        sent
    })
}

fn start(processes: &Processes, program: &Program, tty: Option<WinSize>) -> Result<(Started, Streams), String> {
    let text = |err: io::Error| err.to_string();
    let own_uid = Uid::effective().as_raw();
    // Only root can change the user. Without root (in tests) the program has to run as the same one.
    let user = (own_uid == 0).then_some(&program.user);
    if user.is_none() && program.user.uid != own_uid {
        return Err(format!("only root can run a program as uid {}", program.user.uid));
    }

    let mut command = Command::new(&program.path);
    command
        .arg0(&program.args[0])
        .args(&program.args[1..])
        .env_clear()
        .envs(&program.env)
        .current_dir(&program.cwd);
    let failed = |err: io::Error| format!("{}: {err}", program.path.display());

    if let Some(size) = tty {
        let (terminal, path) = open_terminal(size).map_err(text)?;
        // Its size has to be there before the program looks.
        let program_end = open_tty(&path).map_err(text)?;
        fchown(&program_end, Some(program.user.uid), None).map_err(text)?;
        for set in [Command::stdin, Command::stdout, Command::stderr] {
            set(&mut command, Stdio::from(program_end.try_clone().map_err(text)?));
        }
        sys::new_session(&mut command, Some(path), user);
        let clone = || terminal.try_clone().map_err(text);
        let (for_resize, for_output) = (clone()?, clone()?);
        let started = processes.spawn(&mut command, Some(for_resize)).map_err(failed)?;
        let streams = Streams {
            stdin: terminal,
            outputs: vec![(Kind::Data, for_output)],
        };
        return Ok((started, streams));
    }

    let pipes = || -> io::Result<_> { Ok((io::pipe()?, io::pipe()?, io::pipe()?)) };
    let ((stdin_end, stdin), (stdout, stdout_end), (stderr, stderr_end)) = pipes().map_err(text)?;
    // So that it can open /dev/stdout by name, as many programs do for their logs.
    if let Some(user) = user {
        for end in [stdin_end.as_fd(), stdout_end.as_fd(), stderr_end.as_fd()] {
            fchown(end, Some(user.uid), Some(user.gid)).map_err(text)?;
        }
    }
    command.stdin(stdin_end).stdout(stdout_end).stderr(stderr_end);
    sys::new_session(&mut command, None, user);
    let started = processes.spawn(&mut command, None).map_err(failed)?;
    let streams = Streams {
        stdin: File::from(OwnedFd::from(stdin)),
        outputs: vec![
            (Kind::Data, File::from(OwnedFd::from(stdout))),
            (Kind::Stderr, File::from(OwnedFd::from(stderr))),
        ],
    };
    // Dropping the command closes our copies of the program's ends.
    Ok((started, streams))
}

/// Opens a new terminal: our end, and the path of the program's end.
fn open_terminal(size: WinSize) -> io::Result<(File, CString)> {
    let terminal = pty::posix_openpt(OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_CLOEXEC)?;
    pty::grantpt(&terminal)?;
    pty::unlockpt(&terminal)?;
    let path = CString::new(pty::ptsname_r(&terminal)?)?;
    let terminal = File::from(OwnedFd::from(terminal));
    sys::set_window_size(&terminal, size)?;
    Ok((terminal, path))
}

/// Opens the program's end of a terminal without making it the terminal of init.
fn open_tty(path: &CString) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OFlag::O_NOCTTY.bits())
        .open(path.to_string_lossy().as_ref())
}

/// Passes what the host sends to the program, until the host is gone or the connection was shut down.
fn feed(stream: &UnixStream, stdin: File, is_terminal: bool) {
    // Without it a program that does not read would block the write, and nobody would notice that the host is gone.
    if set_nonblocking(&stdin).is_err() {
        return;
    }
    let mut stdin = Some(stdin);
    while let Ok(Some(frame)) = frame::read(stream) {
        match frame.kind {
            Kind::Data => {
                if let Some(to) = &stdin {
                    match write_all(to, &frame.payload, stream) {
                        Ok(true) => {}
                        Ok(false) => return,
                        // The program closed its input. What else comes for it is dropped.
                        Err(_) => stdin = None,
                    }
                }
            }
            Kind::Eof if is_terminal => {}
            Kind::Eof => stdin = None,
            _ => return,
        }
    }
}

/// Writes to a non-blocking file. Returns `false` if the connection ended while the program did not read.
fn write_all(mut to: &File, mut bytes: &[u8], stream: &UnixStream) -> io::Result<bool> {
    while !bytes.is_empty() {
        match to.write(bytes) {
            Ok(n) => bytes = &bytes[n..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                let mut fds = [
                    PollFd::new(to.as_fd(), PollFlags::POLLOUT),
                    PollFd::new(stream.as_fd(), HOST_GONE),
                ];
                wait(&mut fds, PollTimeout::NONE)?;
                // None: nix does not know the flag.
                if fds[1].any() != Some(false) {
                    return Ok(false);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(true)
}

/// Sends what the program writes until it has closed this stream, or has ended and left nothing more to read.
fn pump(mut from: File, kind: Kind, writer: &Mutex<&UnixStream>, ended: &PipeReader) {
    if set_nonblocking(&from).is_err() {
        return;
    }
    let mut buf = vec![0; MAX_DATA];
    let mut deadline = None;
    loop {
        match from.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                let writer = writer.lock().unwrap_or_else(PoisonError::into_inner);
                if frame::write(*writer, kind, &buf[..n]).is_err() {
                    return;
                }
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    return;
                }
                continue;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            // EIO: nobody has the terminal open any more.
            Err(_) => return,
        }
        let mut fds = [
            PollFd::new(from.as_fd(), PollFlags::POLLIN),
            PollFd::new(ended.as_fd(), PollFlags::POLLIN),
        ];
        let waited = if deadline.is_some() {
            wait(&mut fds[..1], PollTimeout::try_from(QUIET).unwrap_or(PollTimeout::ZERO))
        } else {
            wait(&mut fds, PollTimeout::NONE)
        };
        match waited {
            Ok(true) => {}
            Ok(false) | Err(_) => return,
        }
        if deadline.is_none() && fds[1].any() == Some(true) {
            deadline = Some(Instant::now() + DRAIN);
        }
    }
}

/// Waits for one of `fds`. Returns `false` if the time was over first.
fn wait(fds: &mut [PollFd<'_>], timeout: PollTimeout) -> io::Result<bool> {
    loop {
        match poll(fds, timeout) {
            Ok(n) => return Ok(n > 0),
            Err(Errno::EINTR) => {}
            Err(err) => return Err(err.into()),
        }
    }
}

fn set_nonblocking(file: &File) -> io::Result<()> {
    let flags = OFlag::from_bits_retain(fcntl::fcntl(file, FcntlArg::F_GETFL)?);
    fcntl::fcntl(file, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    Ok(())
}
