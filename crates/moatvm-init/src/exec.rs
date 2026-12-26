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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use moatvm_proto::frame::{self, Kind, MAX_DATA};
use moatvm_proto::{Error, INPUT_WINDOW, Reply, WinSize};
use nix::errno::Errno;
use nix::fcntl::{self, FcntlArg, OFlag};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::pty;
use nix::unistd::Uid;

use crate::processes::{Processes, Started};
use crate::resolve::Program;
use crate::{log, sys};

/// After the program has ended its output goes on until it is quiet for this long…
const QUIET: Duration = Duration::from_millis(100);
/// …but no longer than this, if something it left behind keeps writing.
const DRAIN: Duration = Duration::from_secs(2);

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
    let writer = Mutex::new(stream);
    let queued = AtomicUsize::new(0);
    let (writer, ended, queued) = (&writer, &ended, &queued);
    thread::scope(|scope| {
        let (input, queue) = mpsc::channel();
        let start_threads = || -> io::Result<Vec<_>> {
            thread::Builder::new().spawn_scoped(scope, move || {
                receive(stream, input, queued, tty.is_some());
                // Either the host is gone, or the program has ended and this does nothing.
                processes.kill(id);
            })?;
            thread::Builder::new().spawn_scoped(scope, move || feed(stdin, &queue, queued, writer, ended))?;
            let pump =
                |(kind, from)| thread::Builder::new().spawn_scoped(scope, move || pump(from, kind, writer, ended));
            outputs.into_iter().map(pump).collect()
        };
        let sent = match start_threads() {
            Ok(pumps) => {
                let exit = started.exited.recv();
                drop(running);
                for pump in pumps {
                    let _ = pump.join();
                }
                match exit {
                    Ok(exit) => send(writer, |stream| frame::send(stream, &exit)),
                    Err(_) => Err(Error::Closed),
                }
            }
            // The guest has run out of threads, maybe through this very program. Nobody can look after it.
            Err(err) => {
                processes.kill(id);
                drop(running);
                Err(io::Error::new(err.kind(), format!("cannot start a thread: {err}")).into())
            }
        };
        // Ends receive, which waits for the host, and whoever waits to send.
        let _ = stream.shutdown(Shutdown::Both);
        sent
    })
}

/// Writes one frame. Several threads share the connection.
fn send(writer: &Mutex<&UnixStream>, write: impl FnOnce(&UnixStream) -> Result<(), Error>) -> Result<(), Error> {
    write(*writer.lock().unwrap_or_else(PoisonError::into_inner))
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

/// Queues what the host sends, until the host is gone or the connection was shut down.
///
/// It never waits for the program. If it did, the connection's buffer could fill up, and then Firecracker does not look
/// at the host's end any more and does not tell the guest that the host has closed it. The host's window bounds the
/// queue; `queued` counts its bytes.
fn receive(stream: &UnixStream, input: Sender<Vec<u8>>, queued: &AtomicUsize, is_terminal: bool) {
    // Dropping the sender ends the input.
    let mut input = Some(input);
    while let Ok(Some(frame)) = frame::read(stream) {
        match frame.kind {
            Kind::Data => {
                let len = frame.payload.len();
                if queued.fetch_add(len, Ordering::Relaxed) + len > INPUT_WINDOW as usize {
                    log!("the host sent more input than allowed");
                    return;
                }
                if let Some(input) = &input {
                    // Fails when the program has ended.
                    let _ = input.send(frame.payload);
                }
            }
            Kind::Eof if is_terminal => {}
            Kind::Eof => input = None,
            _ => return,
        }
    }
}

/// Passes the queue on to the program and allows the host to send as much again.
fn feed(
    stdin: File,
    queue: &Receiver<Vec<u8>>,
    queued: &AtomicUsize,
    writer: &Mutex<&UnixStream>,
    ended: &PipeReader,
) -> Result<(), Error> {
    // Something the program left behind may hold its input open without reading. Do not wait for that.
    set_nonblocking(&stdin)?;
    let mut stdin = Some(stdin);
    for bytes in queue {
        if let Some(to) = &stdin {
            match write_all(to, &bytes, ended) {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                // The program closed its input. What else comes for it is dropped.
                Err(_) => stdin = None,
            }
        }
        queued.fetch_sub(bytes.len(), Ordering::Relaxed);
        // One frame holds at most 64 KiB, and none is empty.
        send(writer, |stream| frame::send_credit(stream, bytes.len() as u32))?;
    }
    Ok(())
}

/// Writes to a non-blocking file. Returns `false` if the program ended without reading everything.
fn write_all(mut to: &File, mut bytes: &[u8], ended: &PipeReader) -> io::Result<bool> {
    while !bytes.is_empty() {
        match to.write(bytes) {
            Ok(n) => bytes = &bytes[n..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                let mut fds = [
                    PollFd::new(to.as_fd(), PollFlags::POLLOUT),
                    PollFd::new(ended.as_fd(), PollFlags::POLLIN),
                ];
                wait(&mut fds, PollTimeout::NONE)?;
                if fds[1].any() == Some(true) {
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
    // Once the program has ended: when to stop, and how many of the next bytes may still be its own. Those are sent
    // however long the host takes. What comes after them was written by something it left behind.
    let mut rest: Option<(Instant, usize)> = None;
    loop {
        let got = match from.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => 0,
            // EIO: nobody has the terminal open any more.
            Err(_) => return,
        };
        if got > 0 && send(writer, |stream| frame::write(stream, kind, &buf[..got])).is_err() {
            return;
        }
        if let Some((deadline, own)) = &mut rest {
            *own = if got > 0 { own.saturating_sub(got) } else { 0 };
            if *own == 0 && Instant::now() >= *deadline {
                return;
            }
            if got == 0 {
                let mut fds = [PollFd::new(from.as_fd(), PollFlags::POLLIN)];
                let quiet = PollTimeout::try_from(QUIET).unwrap_or(PollTimeout::ZERO);
                if !matches!(wait(&mut fds, quiet), Ok(true)) {
                    return;
                }
            }
            continue;
        }
        // Look for the end after every read, not only when there is nothing to read: that may never happen.
        let mut fds = [
            PollFd::new(from.as_fd(), PollFlags::POLLIN),
            PollFd::new(ended.as_fd(), PollFlags::POLLIN),
        ];
        let timeout = if got > 0 { PollTimeout::ZERO } else { PollTimeout::NONE };
        if wait(&mut fds, timeout).is_err() {
            return;
        }
        if fds[1].any() == Some(true) {
            rest = Some((Instant::now() + DRAIN, capacity(&from)));
        }
    }
}

/// How much a pipe can hold. The kernel's buffer of a terminal is smaller than the default used for it here.
fn capacity(from: &File) -> usize {
    fcntl::fcntl(from, FcntlArg::F_GETPIPE_SZ)
        .ok()
        .and_then(|size| usize::try_from(size).ok())
        .unwrap_or(MAX_DATA)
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

#[cfg(test)]
mod tests {
    use nix::sys::socket::setsockopt;
    use nix::sys::socket::sockopt::SndBuf;

    use super::*;

    #[test]
    fn a_slow_host_gets_all_that_the_program_wrote() {
        // A program can make its pipe larger, and then it leaves more behind than one read takes.
        const SIZE: usize = 4 * MAX_DATA;
        let (from, mut to) = io::pipe().expect("pipe");
        fcntl::fcntl(&to, FcntlArg::F_SETPIPE_SZ(SIZE as i32)).expect("a larger pipe");
        to.write_all(&[7; SIZE]).expect("fill the pipe");
        let (ended, running) = io::pipe().expect("pipe");
        drop(running);
        let (host, guest) = UnixStream::pair().expect("pair");
        setsockopt(&guest, SndBuf, &4096).expect("a small buffer");
        let reader = thread::spawn(move || {
            let mut got = 0;
            while let Ok(Some(frame)) = frame::read(&host) {
                got += frame.payload.len();
                thread::sleep(DRAIN * 2 / 3);
            }
            got
        });
        pump(File::from(OwnedFd::from(from)), Kind::Data, &Mutex::new(&guest), &ended);
        drop(guest);
        assert_eq!(reader.join().expect("no panic"), SIZE);
        // Open until now, as if something in the background had it: the end of the pipe did not stop the pump.
        drop(to);
    }
}
