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
/// What goes to a terminal is filtered ([`Filter`]); what goes to a file or a pipe is data and stays as it is.
pub(crate) fn attach<D: Dial + Send + Sync + 'static>(
    guest: &Arc<Guest<D>>,
    exec: &Exec,
    signals: &Signals,
) -> Result<Exit> {
    let failed = |e: moatvm_proto::Error| Error::Guest(format!("run the agent: {e}"));
    let process = guest.exec(exec).map_err(failed)?;
    let (id, mut output) = (process.id, process.output);
    signals.watch(Arc::clone(guest), id);

    let raw = exec.tty.map(|_| RawMode::start()).transpose()?;
    let done = Arc::new(AtomicBool::new(false));
    let input = {
        let (done, stdin) = (Arc::clone(&done), process.stdin);
        // A terminal that is not passed on has nothing to say: the program would wait for the user, who does not know.
        let nothing = exec.tty.is_none() && io::stdin().is_terminal();
        thread::spawn(move || forward_input(stdin, nothing, &done))
    };

    let mut stdout = Sink::new(io::stdout(), io::stdout().is_terminal());
    let mut stderr = Sink::new(io::stderr(), io::stderr().is_terminal());
    let result = loop {
        let written = match output.next() {
            Ok(Event::Stdout(bytes)) => stdout.write(&bytes),
            Ok(Event::Stderr(bytes)) => stderr.write(&bytes),
            Ok(Event::Exit(exit)) => break Ok(exit),
            Err(e) => break Err(failed(e)),
        };
        if !written {
            // As when a terminal is closed. The program can still finish its work, so the result is not lost.
            let _ = guest.signal(id, HANGUP);
        }
    };
    signals.unwatch();
    done.store(true, Ordering::Relaxed);
    let _ = input.join();
    if raw.is_some() {
        stdout.reset();
    }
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
    fn new(to: W, terminal: bool) -> Self {
        Self {
            to,
            filter: terminal.then(Filter::default),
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
        for (terminal, want) in [(true, b"ab".as_slice()), (false, evil)] {
            let mut out = Vec::new();
            assert!(Sink::new(&mut out, terminal).write(evil));
            assert_eq!(out, want);
        }
    }

    #[test]
    fn a_closed_stream_is_reported_once() {
        let mut sink = Sink::new(Closed, false);
        assert!(!sink.write(b"x"));
        assert!(sink.write(b"x"));
    }
}
