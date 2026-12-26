//! Connects a program in the guest with the standard streams of this process.

use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use moatvm_proto::host::{Dial, Event, Guest, Stdin};
use moatvm_proto::{Exec, Exit, WinSize};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};

use crate::filter::Filter;
use crate::signals::Signals;
use crate::{Error, Result};

/// SIGHUP, as the guest knows it: the program's output has nowhere to go any more.
const HANGUP: u8 = 1;
/// How soon the reader of the input notices that the program has ended.
const INPUT_PAUSE: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 50_000_000,
};

/// Whether a program gets a terminal: only if a person can both read and type.
pub fn interactive() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

/// The size of the user's terminal.
pub(crate) fn size() -> WinSize {
    match tcgetwinsize(io::stdout()) {
        Ok(size) if size.ws_row > 0 && size.ws_col > 0 => WinSize {
            rows: size.ws_row,
            cols: size.ws_col,
        },
        _ => WinSize { rows: 24, cols: 80 },
    }
}

/// The terminal passes every key on as it is, until this is dropped.
struct RawMode(Termios);

impl RawMode {
    fn start() -> Result<Self> {
        let failed = |e: rustix::io::Errno| Error::io("set up the terminal", e.into());
        let before = tcgetattr(io::stdin()).map_err(failed)?;
        let mut raw = before.clone();
        raw.make_raw();
        tcsetattr(io::stdin(), OptionalActions::Now, &raw).map_err(failed)?;
        Ok(Self(before))
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // Flush: an answer of the terminal to a question of the guest must not end up in the user's shell.
        let _ = tcsetattr(io::stdin(), OptionalActions::Flush, &self.0);
    }
}

/// Runs `exec` until it ends. With `exec.tty` the user's terminal becomes that of the program.
///
/// What goes to a terminal is filtered ([`Filter`]); what goes to a file or a pipe is data and stays as it is. If the
/// guest does not say that the program has ended although it was killed, the connection is closed ([`Signals`]).
pub(crate) fn attach<D: Dial + Send + Sync + 'static>(
    guest: &Arc<Guest<D>>,
    exec: &Exec,
    signals: &Signals,
) -> Result<Exit> {
    let failed = |e: moatvm_proto::Error| Error::Guest(format!("run the agent: {e}"));
    let process = guest.exec(exec).map_err(failed)?;
    let (id, mut output) = (process.id, process.output);
    signals.watch(Arc::clone(guest), id, output.closer().map_err(failed)?);

    let raw = exec.tty.map(|_| RawMode::start()).transpose()?;
    let done = Arc::new(AtomicBool::new(false));
    let input = {
        let (done, stdin) = (Arc::clone(&done), process.stdin);
        // A terminal that is not passed on has nothing to say: the program would wait for the user, who does not know.
        let nothing = exec.tty.is_none() && io::stdin().is_terminal();
        thread::spawn(move || forward_input(stdin, nothing, &done))
    };

    // With a terminal of its own the program writes everything to it, so what comes as standard error is not drawing.
    let drawing = if exec.tty.is_some() {
        Filter::default
    } else {
        Filter::text
    };
    let mut stdout = Sink::new(io::stdout(), io::stdout().is_terminal().then(drawing));
    let mut stderr = Sink::new(io::stderr(), io::stderr().is_terminal().then(Filter::text));
    let result = loop {
        let written = match output.next() {
            Ok(Event::Stdout(bytes)) => stdout.write(&bytes),
            Ok(Event::Stderr(bytes)) => stderr.write(&bytes),
            Ok(Event::Exit(exit)) => break Ok(exit),
            Err(_) if signals.gave_up() => {
                break Err(Error::Guest(
                    "the agent did not end, not even when it was killed".to_owned(),
                ));
            }
            Err(e) => break Err(failed(e)),
        };
        if !written {
            // As when a terminal is closed. The program can still finish its work, so the result is not lost.
            let _ = guest.signal(id, HANGUP);
        }
    };
    signals.unwatch();
    done.store(true, Ordering::Relaxed);
    // Closes the connection, on which the thread could still be writing: the guest does not have to read.
    drop(output);
    let _ = input.join();
    stderr.reset();
    stdout.reset();
    // Now the terminal is the user's again.
    drop(raw);
    result
}

/// One of our output streams.
struct Sink<W> {
    to: W,
    filter: Option<Filter>,
    buffer: Vec<u8>,
    broken: bool,
}

impl<W: Write> Sink<W> {
    fn new(to: W, filter: Option<Filter>) -> Self {
        Self {
            to,
            filter,
            buffer: Vec::new(),
            broken: false,
        }
    }

    /// Returns false once, when it turns out that nobody reads any more. After that everything is dropped.
    fn write(&mut self, bytes: &[u8]) -> bool {
        if self.broken {
            return true;
        }
        let bytes = match &mut self.filter {
            Some(filter) => {
                self.buffer.clear();
                filter.push(bytes, &mut self.buffer);
                &self.buffer
            }
            None => bytes,
        };
        self.broken = self.to.write_all(bytes).and_then(|()| self.to.flush()).is_err();
        !self.broken
    }

    fn reset(&mut self) {
        if let Some(filter) = &mut self.filter {
            let mut out = Vec::new();
            filter.reset(&mut out);
            let _ = self.to.write_all(&out).and_then(|()| self.to.flush());
        }
    }
}

fn forward_input(mut to: Stdin, nothing: bool, done: &AtomicBool) {
    let mut buf = [0; 16 << 10];
    while !nothing && !done.load(Ordering::Relaxed) {
        let stdin = io::stdin();
        // Not a blocking read: it would take the first key the user types after the program has ended.
        match poll(&mut [PollFd::new(&stdin.as_fd(), PollFlags::IN)], Some(&INPUT_PAUSE)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Ok(_) => {}
            Err(_) => break,
        }
        match stdin.lock().read(&mut buf) {
            Ok(0) => break,
            // Blocks while the program does not read. When it ends, this fails.
            Ok(n) if to.write_all(&buf[..n]).is_err() => return,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let _ = to.close();
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use moatvm_proto::{Reply, Request, frame};
    use rustix::process::{Signal, getpid, kill_process};

    use super::*;

    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn only_a_terminal_is_protected() {
        let evil = b"a\x1b]52;c;AAAA\x07b";
        for (filter, want) in [(Some(Filter::default()), b"ab".as_slice()), (None, evil)] {
            let mut out = Vec::new();
            assert!(Sink::new(&mut out, filter).write(evil));
            assert_eq!(out, want);
        }
    }

    /// Such a guest was taken over, or it is out of memory for good. SIGTERM still has to end the session.
    #[test]
    fn a_guest_that_does_not_say_that_the_agent_has_ended_is_not_waited_for() {
        let guest = Guest::new(|_| {
            let (ours, theirs) = UnixStream::pair()?;
            thread::spawn(move || {
                let reply = match frame::receive(&theirs) {
                    Ok(Request::Exec(_)) => Reply::Started { process: 1 },
                    _ => Reply::Ok,
                };
                let _ = frame::send(&theirs, &reply);
                thread::sleep(Duration::from_secs(60));
            });
            Ok(ours)
        });
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let grace = Duration::from_millis(200);
        let signals = Signals::start_with(runtime.handle(), Path::new("/nowhere"), (grace, grace)).expect("signals");
        thread::spawn(|| {
            thread::sleep(Duration::from_millis(100));
            kill_process(getpid(), Signal::TERM).expect("signal");
        });
        let start = Instant::now();
        let err = attach(&Arc::new(guest), &Exec::default(), &signals).expect_err("no end");
        assert!(err.to_string().contains("did not end"), "{err}");
        assert!(start.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn a_closed_stream_is_reported_once() {
        let mut sink = Sink::new(Closed, None);
        assert!(!sink.write(b"x"));
        assert!(sink.write(b"x"));
    }
}

/// The whole way of keys and output, with a terminal at both ends. The program that has it is this one, started again,
/// because the code works on the standard streams of its process.
#[cfg(all(test, target_os = "linux"))]
mod pty_tests {
    use std::fs::File;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use rustix::process::{Pid, Signal, getegid, geteuid, kill_process};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use rustix::termios::{LocalModes, Winsize, tcsetwinsize};

    use super::*;
    use crate::workspace::tests::guest;

    const SCRIPT: &str = r#"printf '\033]52;c;AAAA\007'; stty size; stty raw -echo
        echo "key $(head -c 1 | od -An -tx1)"; until [ "$(stty size)" = "50 132" ]; do sleep 0.05; done
        printf '\033[?1049hbye'; exit 4"#;

    #[test]
    #[ignore = "not a test, but the other half of one"]
    fn attached_process() {
        if !interactive() {
            return;
        }
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let signals = Signals::start(runtime.handle(), std::path::Path::new("/nowhere")).expect("signals");
        let exec = Exec {
            args: ["sh", "-c", SCRIPT].map(str::to_owned).to_vec(),
            user: format!("{}:{}", geteuid(), getegid()),
            tty: Some(size()),
            ..Exec::default()
        };
        let exit = attach(&Arc::new(guest()), &exec, &signals).expect("attach");
        println!("<exit {}>", exit.code);
    }

    #[test]
    fn a_terminal_from_end_to_end() {
        let ours = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
        grantpt(&ours).expect("grantpt");
        unlockpt(&ours).expect("unlockpt");
        let name = ptsname(&ours, Vec::new())
            .expect("ptsname")
            .into_string()
            .expect("name");
        let theirs = File::options().read(true).write(true).open(name).expect("open");
        let resize = |rows, cols| {
            let size = Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            tcsetwinsize(&ours, size).expect("resize");
        };
        resize(30, 100);
        let end = || Stdio::from(theirs.try_clone().expect("clone"));
        let mut child = Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", "--ignored", "--nocapture"])
            .arg("terminal::pty_tests::attached_process")
            .stdin(end())
            .stdout(end())
            .stderr(end())
            .spawn()
            .expect("start");
        let canonical = || {
            tcgetattr(&theirs)
                .expect("tcgetattr")
                .local_modes
                .contains(LocalModes::ICANON)
        };

        let mut screen = File::from(ours);
        let (mut seen, mut buf) = (String::new(), [0; 4096]);
        let start = Instant::now();
        let mut wait_for = |screen: &mut File, text: &str| {
            while !seen.contains(text) {
                assert!(
                    start.elapsed() < Duration::from_secs(30),
                    "waiting for {text:?}: {seen:?}"
                );
                let n = screen.read(&mut buf).expect("read");
                seen += &String::from_utf8_lossy(&buf[..n]);
            }
            seen.clone()
        };
        wait_for(&mut screen, "30 100");
        assert!(!canonical(), "keys are passed on one by one");
        // Ctrl-C is a key like any other.
        std::thread::sleep(Duration::from_millis(300));
        screen.write_all(b"\x03").expect("type");
        wait_for(&mut screen, "key  03");
        let size = Winsize {
            ws_row: 50,
            ws_col: 132,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        tcsetwinsize(&screen, size).expect("resize");
        kill_process(Pid::from_child(&child), Signal::WINCH).expect("signal");
        let seen = wait_for(&mut screen, "<exit 4>");
        assert!(!seen.contains("]52;"), "{seen:?}");
        assert!(seen.contains("bye\x1b[?1049l"), "the screen is put back: {seen:?}");
        assert!(canonical(), "the terminal is as it was");
        assert!(child.wait().expect("wait").success());
    }
}
