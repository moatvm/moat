//! Connects a program in the guest with the standard streams of this process.

pub(crate) mod fence;
pub(crate) mod filter;
pub(crate) mod keys;
pub(crate) mod menu;
pub(crate) mod modes;
#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) mod pty;
pub(crate) mod screen;
pub(crate) mod signals;
pub mod tell;
pub(crate) mod typing;

use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use moatvm_proto::host::{Dial, Event, Guest, Stdin};
use moatvm_proto::{Exec, Exit, WinSize, printable};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};

use crate::terminal::filter::Filter;
use crate::terminal::signals::Signals;
use crate::{Error, Result};

/// SIGHUP, as the guest knows it: the program's output has nowhere to go any more.
pub(crate) const HANGUP: u8 = 1;
/// How soon the reader of the input notices that the program has ended.
pub(crate) const INPUT_PAUSE: Timespec = Timespec {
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

/// What a program can find out about the user's terminal from its environment.
pub(crate) fn environment() -> Vec<(String, String)> {
    let value = |name: &str| Some((name.to_owned(), std::env::var(name).ok()?));
    ["TERM", "COLORTERM"].into_iter().filter_map(value).collect()
}

/// The size and the environment of the terminal that the agent gets. Without a terminal of the user's it is one as most
/// are, and whoever attaches later changes the size.
pub(crate) fn for_agent() -> (WinSize, Vec<(String, String)>) {
    if interactive() {
        return (size(), environment());
    }
    let term = ("TERM".to_owned(), "xterm-256color".to_owned());
    (WinSize { rows: 24, cols: 80 }, vec![term])
}

/// The terminal passes every key on as it is, until this is dropped.
pub struct RawMode(Termios);

impl RawMode {
    pub fn start() -> Result<Self> {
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

/// Which of our streams a program without a terminal of its own gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Streams {
    /// All three.
    Ours,
    /// Nothing to read, and what it prints goes to standard error: the others belong to the agent, which comes later.
    Aside,
}

/// Runs `exec` until it ends. With `exec.tty` the user's terminal becomes that of the program.
///
/// What goes to a terminal is filtered ([`Filter`]); what goes to a file or a pipe is data and stays as it is. If the
/// guest does not say that the program has ended although it was killed, the connection is closed ([`Signals`]).
pub(crate) fn attach<D: Dial + Send + Sync + 'static>(
    guest: &Arc<Guest<D>>,
    exec: &Exec,
    signals: &Signals,
    streams: Streams,
) -> Result<Exit> {
    let name = exec.args.first().map_or("", String::as_str);
    let failed = |e: moatvm_proto::Error| Error::Guest(format!("run {}: {e}", printable(name)));
    let process = guest.exec(exec).map_err(failed)?;
    let (id, mut output) = (process.id, process.output);
    signals.watch(Arc::clone(guest), id, output.closer().map_err(failed)?);

    let raw = exec.tty.map(|_| RawMode::start()).transpose()?;
    let done = Arc::new(AtomicBool::new(false));
    let input = {
        let (done, stdin) = (Arc::clone(&done), process.stdin);
        // A terminal that is not passed on has nothing to say: the program would wait for the user, who does not know.
        let nothing = streams == Streams::Aside || exec.tty.is_none() && io::stdin().is_terminal();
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
            Ok(Event::Stdout(bytes)) if streams == Streams::Ours => stdout.write(&bytes),
            Ok(Event::Stdout(bytes) | Event::Stderr(bytes)) => stderr.write(&bytes),
            Ok(Event::Exit(exit)) => break Ok(exit),
            Err(_) if signals.gave_up() => {
                break Err(Error::Guest(
                    "the program did not end, not even when it was killed".to_owned(),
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
pub(crate) struct Sink<W> {
    to: W,
    filter: Option<Filter>,
    buffer: Vec<u8>,
    broken: bool,
}

impl<W: Write> Sink<W> {
    pub fn new(to: W, filter: Option<Filter>) -> Self {
        Self {
            to,
            filter,
            buffer: Vec::new(),
            broken: false,
        }
    }

    /// Returns false once, when it turns out that nobody reads any more. After that everything is dropped.
    pub fn write(&mut self, bytes: &[u8]) -> bool {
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

    pub fn reset(&mut self) {
        if let Some(filter) = &mut self.filter {
            let mut out = Vec::new();
            filter.reset(&mut out);
            let _ = self.to.write_all(&out).and_then(|()| self.to.flush());
        }
    }

    /// Writes something of our own.
    pub fn write_plain(&mut self, bytes: &[u8]) {
        let _ = self.to.write_all(bytes).and_then(|()| self.to.flush());
    }

    /// Shows `title` instead of the program's, or the program's again.
    pub fn set_title(&mut self, title: Option<&str>) {
        let Some(filter) = &mut self.filter else { return };
        if title.is_none() && !filter.keeps_title {
            return;
        }
        filter.keeps_title = title.is_some();
        let title = format!("\x1b]2;{}\x07", title.unwrap_or(&filter.modes.title));
        self.write_plain(title.as_bytes());
    }

    /// Whether the program has switched to the alternate screen.
    pub fn alternate(&self) -> bool {
        self.filter.as_ref().is_some_and(|filter| filter.modes.alternate)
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
        let signals = Signals::start_with(runtime.handle(), &[], None, (grace, grace)).expect("signals");
        thread::spawn(|| {
            thread::sleep(Duration::from_millis(100));
            kill_process(getpid(), Signal::TERM).expect("signal");
        });
        let start = Instant::now();
        let err = attach(&Arc::new(guest), &Exec::default(), &signals, Streams::Ours).expect_err("no end");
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
#[cfg(test)]
#[cfg(target_os = "linux")]
mod pty_tests {
    use rustix::process::{getegid, geteuid};

    use super::*;
    use crate::terminal::pty::Pty;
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
        let signals = Signals::start(runtime.handle(), &[], None).expect("signals");
        let exec = Exec {
            args: ["sh", "-c", SCRIPT].map(str::to_owned).to_vec(),
            user: format!("{}:{}", geteuid(), getegid()),
            tty: Some(size()),
            ..Exec::default()
        };
        let exit = attach(&Arc::new(guest()), &exec, &signals, Streams::Ours).expect("attach");
        println!("<exit {}>", exit.code);
    }

    #[test]
    fn a_terminal_from_end_to_end() {
        let mut pty = Pty::new(30, 100);
        let mut child = pty.run("terminal::pty_tests::attached_process", &[]);
        pty.wait_for("30 100");
        assert!(!pty.canonical(), "keys are passed on one by one");
        // Ctrl-C is a key like any other.
        std::thread::sleep(std::time::Duration::from_millis(300));
        pty.type_in(b"\x03");
        pty.wait_for("key  03");
        pty.resize(50, 132, &child);
        pty.wait_for("<exit 4>");
        assert!(!pty.seen.contains("]52;"), "{:?}", pty.seen);
        let end = "bye\x1b[<99u\x1b[=0u\x1b[?1049l";
        assert!(pty.seen.contains(end), "the screen is put back: {:?}", pty.seen);
        assert!(pty.canonical(), "the terminal is as it was");
        assert!(child.wait().expect("wait").success());
    }
}
