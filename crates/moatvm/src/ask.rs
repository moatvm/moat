//! Questions to the user before a session starts. See `docs/run.md`.

use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};

use moatvm_session::tell::{self, Look, Style};
use moatvm_session::{Error, RawMode};
use rustix::process::{Signal, getpid, kill_process};
use rustix::termios::{QueueSelector, tcdrain, tcflush};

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
    let raw = RawMode::start()?;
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
    let done = loop {
        // Not through the standard library, which reads ahead.
        let typed = match rustix::io::read(io::stdin(), &mut buf) {
            Ok(n) => &buf[..n],
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(unread(e.into())),
        };
        let next = menu.press(typed, Instant::now());
        if next != Next::Wait {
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
    /// When something came that nobody types.
    pasted: Option<Instant>,
}

impl<'a> Menu<'a> {
    fn new(choices: &'a [Choice]) -> Self {
        Self {
            choices,
            at: choices.len().saturating_sub(1),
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
                let meant = meant(text, self.choices);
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
        let cases: [(&[&str], Next, usize); 18] = [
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
