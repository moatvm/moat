//! Questions to the user before a session starts. See `docs/run.md`.

use std::io::{self, IsTerminal};
use std::os::fd::AsFd;
use std::os::unix::thread::JoinHandleExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use moatvm_session::tell::{self, Look, Style};
use moatvm_session::{Arrows, Error, RawMode};
use nix::sys::pthread::pthread_kill;
use nix::sys::signal::{SigSet, Signal as Number};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Signal, getpid, kill_process};
use rustix::termios::{OptionalActions, QueueSelector, Termios, tcdrain, tcflush, tcgetattr, tcsetattr};

/// What the user can say.
#[derive(Clone, Copy, Debug)]
pub struct Choice {
    /// The key for it, and the word that does the same.
    pub key: char,
    pub word: &'static str,
    pub text: &'static str,
}

/// What comes in pieces and so quickly was pasted, not typed.
const PASTED: Duration = Duration::from_millis(100);

/// How long the rest of an arrow may take. After that its start was Esc.
const REST: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 50_000_000,
};

/// Whether there is somebody to ask. The question goes to standard error, and the answer comes from standard input.
pub fn can_ask() -> bool {
    moatvm_session::interactive() && io::stderr().is_terminal()
}

/// Asks the user, and returns which of `choices` it is. The last one is what happens without a clear answer.
pub fn ask(question: &str, choices: &[Choice]) -> Result<usize, Error> {
    match Style::of_stderr() {
        Some(style) => choose(style, question, choices),
        None => ask_for_a_line(question, choices),
    }
}

fn unread(e: io::Error) -> Error {
    Error::Invalid(format!("read the answer: {e}"))
}

/// What was typed before the question is no answer to it, also while something was shown that leads to it.
fn forget_input() -> Result<(), Error> {
    tcdrain(io::stderr())
        .and_then(|()| tcflush(io::stdin(), QueueSelector::IFlush))
        .map_err(|e| unread(e.into()))
}

/// For terminals that can only print.
fn ask_for_a_line(question: &str, choices: &[Choice]) -> Result<usize, Error> {
    let safe = choices.len().saturating_sub(1);
    let mut line = question.to_owned();
    for (at, Choice { key, text, .. }) in choices.iter().enumerate() {
        let comma = if at == 0 { "" } else { "," };
        let key = if at == safe {
            "Enter".to_owned()
        } else {
            key.to_string()
        };
        line.push_str(&format!("{comma} {key} {text}"));
    }
    forget_input()?;
    tell::plain(&line);
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(unread)?;
    Ok(meant(&answer, choices).unwrap_or(safe))
}

/// Which choice this is the key or the word for.
fn meant(typed: &str, choices: &[Choice]) -> Option<usize> {
    let typed = typed.trim().to_lowercase();
    choices
        .iter()
        .position(|choice| typed == choice.word || typed == choice.key.to_string())
}

/// A menu below the question. A key only selects, and Enter confirms.
fn choose(style: Style, question: &str, choices: &[Choice]) -> Result<usize, Error> {
    let raw = Raw::start()?;
    forget_input()?;
    tell::write(&format!(
        "\r\n  {} {}\r\n",
        style.paint(Look::Attention, "?"),
        style.paint(Look::Strong, question)
    ));
    let mut menu = Menu::new(choices);
    tell::write(&menu.draw(style, tell::size().1));
    // Back to the line below the question, with nothing there any more.
    let up = format!("\x1b[{}A\r\x1b[J", menu.height());
    let mut buf = [0; 1024];
    let mut arrows = Arrows::default();
    let done = loop {
        let keys = match read(&mut buf, arrows.waits()) {
            // The input has ended.
            Ok(Some([])) => vec![Vec::new()],
            Ok(Some(typed)) => arrows.read(typed),
            Ok(None) => arrows.flush().into_iter().collect(),
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(unread(e.into())),
        };
        let mut pressed = keys.iter().map(|key| menu.press(key, Instant::now()));
        if let Some(next) = pressed.find(|next| *next != Next::Wait) {
            break next;
        }
        tell::write(&format!("{up}{}", menu.draw(style, tell::size().1)));
    };
    let answer = match done {
        Next::Interrupt => "stopped",
        _ => choices.get(menu.at).map_or("", |choice| choice.text),
    };
    tell::write(&format!("{up}    {}\r\n\r\n", style.paint(Look::Faint, answer)));
    drop(raw);
    if done == Next::Interrupt {
        // As if the terminal had sent it.
        let _ = kill_process(getpid(), Signal::INT);
        return Err(Error::Invalid("stopped, and nothing was started".to_owned()));
    }
    Ok(menu.at)
}

/// Reads what was typed. `None` if `soon` is set and nothing has come.
fn read(buf: &mut [u8], soon: bool) -> rustix::io::Result<Option<&[u8]>> {
    let stdin = io::stdin();
    if soon && poll(&mut [PollFd::new(&stdin.as_fd(), PollFlags::IN)], Some(&REST))? == 0 {
        return Ok(None);
    }
    // Not through the standard library, which reads ahead.
    let n = rustix::io::read(&stdin, &mut *buf)?;
    Ok(buf.get(..n))
}

/// The terminal in raw mode, also given back if a signal ends `moat`.
///
/// While it exists, the signals are blocked, and a thread waits for them. So nothing has to be installed that the rest
/// of `moat run` would find. Not SIGHUP: then the terminal is gone.
struct Raw {
    raw: Option<RawMode>,
    before: SigSet,
    done: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Wakes the thread up.
const WAKE: Number = Number::SIGUSR1;

impl Raw {
    fn start() -> Result<Self, Error> {
        let failed = |e: io::Error| Error::Invalid(format!("set up the question: {e}"));
        let modes = tcgetattr(io::stdin()).map_err(|e| failed(e.into()))?;
        let signals: SigSet = [Number::SIGINT, Number::SIGTERM, WAKE].into_iter().collect();
        let before = signals
            .thread_swap_mask(nix::sys::signal::SigmaskHow::SIG_BLOCK)
            .map_err(|e| failed(e.into()))?;
        // From here on dropping it puts everything back.
        let mut this = Self {
            raw: None,
            before,
            done: Arc::default(),
            thread: None,
        };
        let done = Arc::clone(&this.done);
        let thread = thread::Builder::new().spawn(move || wait_for_signal(signals, &modes, &done));
        this.thread = Some(thread.map_err(failed)?);
        this.raw = Some(RawMode::start()?);
        Ok(this)
    }
}

/// Ends the process with the signal that comes, as if nobody had waited for it.
fn wait_for_signal(signals: SigSet, modes: &Termios, done: &AtomicBool) {
    let Ok(signal) = signals.wait() else { return };
    if done.load(Ordering::Acquire) {
        return;
    }
    let _ = tcsetattr(io::stdin(), OptionalActions::Flush, modes);
    let _ = signals.thread_unblock();
    let _ = nix::sys::signal::raise(signal);
    // Whoever has started `moat` wants the signal to be ignored, but the menu has lost its terminal.
    std::process::exit(128 + signal as i32);
}

impl Drop for Raw {
    fn drop(&mut self) {
        // First the terminal: until then the thread has to be there.
        drop(self.raw.take());
        self.done.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = pthread_kill(thread.as_pthread_t(), WAKE);
            let _ = thread.join();
        }
        let _ = self.before.thread_set_mask();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    Wait,
    Done,
    Interrupt,
}

struct Menu<'a> {
    choices: &'a [Choice],
    /// The one that is selected.
    at: usize,
    /// The word so far, if it is typed letter by letter.
    word: String,
    /// When something came that nobody types.
    pasted: Option<Instant>,
}

impl<'a> Menu<'a> {
    fn new(choices: &'a [Choice]) -> Self {
        Self {
            choices,
            at: choices.len().saturating_sub(1),
            word: String::new(),
            pasted: None,
        }
    }

    fn safe(&self) -> usize {
        self.choices.len().saturating_sub(1)
    }

    /// Takes what was read at once. That is one key, unless it was pasted or the terminal was slow.
    fn press(&mut self, typed: &[u8], now: Instant) -> Next {
        // Whatever else came with it.
        if typed.contains(&0x03) {
            return Next::Interrupt;
        }
        if let Some(before) = self.pasted
            && now.duration_since(before) < PASTED
            && !typed.is_empty()
        {
            // The rest of it.
            self.pasted = Some(now);
            return Next::Wait;
        }
        let mut word = std::mem::take(&mut self.word);
        match typed {
            // The input has ended, Ctrl-D, Esc.
            [] | [0x04 | 0x1b] => {
                self.at = self.safe();
                return Next::Done;
            }
            [b'\r' | b'\n'] => return Next::Done,
            b"\x1b[A" | b"\x1bOA" => self.at = self.at.saturating_sub(1),
            b"\x1b[B" | b"\x1bOB" => self.at = (self.at + 1).min(self.safe()),
            _ => {
                let line = typed.strip_suffix(b"\r").or_else(|| typed.strip_suffix(b"\n"));
                let text = str::from_utf8(line.unwrap_or(typed)).unwrap_or_default();
                word.push_str(&text.to_lowercase());
                if line.is_none()
                    && !text.is_empty()
                    && let Some(at) = self.choices.iter().position(|choice| choice.word.starts_with(&word))
                {
                    self.at = at;
                    self.word = word;
                    return Next::Wait;
                }
                let meant = meant(&word, self.choices).or_else(|| meant(text, self.choices));
                if line.is_none() && meant.is_some() {
                    // A key that starts over, and with it perhaps a word.
                    self.word = text.to_lowercase();
                }
                self.at = meant.unwrap_or(self.safe());
                match meant {
                    Some(_) if line.is_some() => return Next::Done,
                    None if typed.len() > 1 => self.pasted = Some(now),
                    _ => {}
                }
            }
        }
        Next::Wait
    }

    /// How many lines [`Self::draw`] takes, each of them one row.
    fn height(&self) -> usize {
        self.choices.len() + 2
    }

    fn draw(&self, style: Style, cols: usize) -> String {
        // The last column stays free: some terminals go on to the next line after it.
        let room = cols.saturating_sub("  > y  ".len() + 1);
        let mut out = String::new();
        for (at, Choice { key, text, .. }) in self.choices.iter().enumerate() {
            let text = tell::cut(text, room);
            let line = if at == self.at {
                let look = if at == self.safe() { Look::Strong } else { Look::Good };
                format!(
                    "  {} {}",
                    style.paint(look, "❯"),
                    style.paint(look, &format!("{key}  {text}"))
                )
            } else {
                format!("    {key}  {text}")
            };
            out.push_str(&line);
            out.push_str("\r\n");
        }
        let help = tell::cut("↑ ↓ or a key selects, Enter confirms", cols.saturating_sub(5));
        out.push_str(&format!("\r\n    {}\r\n", style.paint(Look::Faint, &help)));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHOICES: [Choice; 3] = [
        Choice {
            key: 'y',
            word: "yes",
            text: "yes",
        },
        Choice {
            key: 'w',
            word: "without",
            text: "go on without the file",
        },
        Choice {
            key: 'n',
            word: "no",
            text: "stop",
        },
    ];

    #[test]
    fn only_a_clear_yes_is_one() {
        for (line, want) in [
            ("y\n", Some(0)),
            (" Yes \n", Some(0)),
            ("w\n", Some(1)),
            ("n\n", Some(2)),
            ("\n", None),
            // The input has ended.
            ("", None),
            ("yw\n", None),
        ] {
            assert_eq!(meant(line, &CHOICES), want, "{line:?}");
        }
    }

    /// Each of these is read at once, a second after the one before.
    #[test]
    fn enter_confirms_what_is_selected() {
        let cases: [(&[&str], Next, usize); 27] = [
            (&["\r"], Next::Done, 2),
            (&["y"], Next::Wait, 0),
            (&["y", "\r"], Next::Done, 0),
            (&["Y", "\n"], Next::Done, 0),
            (&["y\r"], Next::Done, 0),
            (&["yes\r"], Next::Done, 0),
            (&["w", "\r"], Next::Done, 1),
            (&["y", "w", "\r"], Next::Done, 1),
            (&["\x1b[A", "\x1b[A", "\x1b[A", "\r"], Next::Done, 0),
            (&["\x1bOA", "\x1b[B", "\x1b[B", "\r"], Next::Done, 2),
            // Letter by letter.
            (&["y", "e", "s", "\r"], Next::Done, 0),
            (&["Y", "E", "S", "\r"], Next::Done, 0),
            (&["w", "i", "t", "h", "o", "u", "t", "\r"], Next::Done, 1),
            (&["n", "o", "\r"], Next::Done, 2),
            (&["y", "e", "s\r"], Next::Done, 0),
            (&["y", "n", "o", "\r"], Next::Done, 2),
            (&["y", "e", "t", "\r"], Next::Done, 2),
            (&["y", "e", "s", "s", "\r"], Next::Done, 2),
            (&["y", "\x1b[B", "e", "\r"], Next::Done, 2),
            // Another key is no yes, and takes one back.
            (&["y", "x", "\r"], Next::Done, 2),
            (&["y", "\x1b"], Next::Done, 2),
            (&["y", "\x04"], Next::Done, 2),
            (&["y", ""], Next::Done, 2),
            (&["y", "\x03"], Next::Interrupt, 0),
            (&["y\x03"], Next::Interrupt, 2),
            // Pasted.
            (&["cd my\r"], Next::Wait, 2),
            (&["y", "y\ry\r"], Next::Wait, 2),
        ];
        for (typed, want, at) in cases {
            let mut menu = Menu::new(&CHOICES);
            let mut now = Instant::now();
            let mut next = Next::Wait;
            for typed in typed {
                assert_eq!(next, Next::Wait, "{typed:?}");
                now += Duration::from_secs(1);
                next = menu.press(typed.as_bytes(), now);
            }
            assert_eq!((next, menu.at), (want, at), "{typed:?}");
        }
    }

    /// It can come in pieces, and one of them can look like an answer.
    #[test]
    fn what_was_pasted_is_no_answer() {
        let mut menu = Menu::new(&CHOICES);
        let start = Instant::now();
        assert_eq!(menu.press(b"cat READM", start), Next::Wait);
        assert_eq!(menu.press(b"y\r", start + PASTED / 2), Next::Wait);
        assert_eq!(menu.press(b"y\r", start + PASTED), Next::Wait);
        assert_eq!(menu.at, 2);
        assert_eq!(menu.press(b"y\r", start + PASTED * 3), Next::Done);
        assert_eq!(menu.at, 0);
    }
}
