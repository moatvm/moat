//! What Moat says on the user's terminal before the agent has it: the steps that take time, and remarks. See
//! `docs/run.md`.
//!
//! All of it goes to standard error. If that is no terminal, or one that cannot do more than print, everything is a plain
//! line that starts with `moat:`.

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::termios::tcgetwinsize;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// How fast the sign of a running step turns.
const TURN: Duration = Duration::from_millis(100);
const TURNING: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
/// Text starts here, behind a sign and a space on each side of it.
const INDENT: usize = 4;
/// Longer lines are hard to read.
const WIDEST: usize = 100;

/// How a part of a line looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Good,
    Bad,
    Attention,
    Strong,
    Faint,
}

/// A terminal that can move the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    colors: bool,
}

impl Style {
    /// The one for standard error, or `None` if only plain lines go there.
    pub fn of_stderr() -> Option<Self> {
        let var = |name| std::env::var(name).ok();
        if !io::stderr().is_terminal() {
            return None;
        }
        Self::new(var("TERM").as_deref(), var("NO_COLOR").as_deref())
    }

    fn new(term: Option<&str>, no_color: Option<&str>) -> Option<Self> {
        match term {
            // The console of Linux has no characters for the signs.
            None | Some("" | "dumb" | "linux") => None,
            Some(_) => Some(Self {
                // <https://no-color.org>
                colors: no_color.is_none_or(str::is_empty),
            }),
        }
    }

    /// One with or without colors, for tests.
    pub fn of(colors: bool) -> Self {
        Self { colors }
    }

    /// `text` in the way it shall look.
    pub fn paint(self, look: Look, text: &str) -> String {
        let code = match look {
            Look::Good => "32",
            Look::Bad => "31",
            Look::Attention => "33",
            Look::Strong => "1",
            Look::Faint => "2",
        };
        let is_color = matches!(look, Look::Good | Look::Bad | Look::Attention);
        if is_color && !self.colors {
            return text.to_owned();
        }
        format!("\x1b[{code}m{text}\x1b[0m")
    }

    /// `text` behind a sign, in as many lines as it takes.
    fn block(self, look: Look, sign: &str, text: &str, cols: usize) -> String {
        let mut out = String::new();
        for (number, line) in wrap(text, cols.min(WIDEST).saturating_sub(INDENT)).iter().enumerate() {
            let sign = if number == 0 {
                self.paint(look, sign)
            } else {
                " ".to_owned()
            };
            let _ = writeln!(out, "  {sign} {line}");
        }
        out
    }
}

/// The rows and columns of the terminal at standard error.
pub fn size() -> (usize, usize) {
    match tcgetwinsize(io::stderr()) {
        Ok(size) if size.ws_row > 0 && size.ws_col > 0 => (size.ws_row.into(), size.ws_col.into()),
        _ => (24, 80),
    }
}

/// Everything Moat itself says goes to standard error.
pub fn plain(text: &str) {
    for line in text.lines() {
        // Not eprintln!, which panics when the terminal is gone.
        let _ = writeln!(io::stderr(), "moat: {line}");
    }
}

/// Writes something that is laid out already.
pub fn write(text: &str) {
    let mut to = io::stderr().lock();
    let _ = to.write_all(text.as_bytes()).and_then(|()| to.flush());
}

/// A remark before the agent has the terminal.
pub fn note(text: &str) {
    match Style::of_stderr() {
        Some(style) => write(&style.block(Look::Attention, "•", text, size().1)),
        None => plain(text),
    }
}

/// Breaks text between words. A word that is too long for a line is left to the terminal, so that a path can still be
/// copied.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for paragraph in text.lines() {
        let mut line = String::new();
        for word in paragraph.split(' ') {
            if !line.is_empty() && line.width() + 1 + word.width() > width {
                lines.push(std::mem::take(&mut line));
            } else if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        lines.push(line);
    }
    lines
}

/// As much of `text` as fits into `width` columns.
pub fn cut(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_owned();
    }
    let mut left = width.saturating_sub(1);
    let fits = |c: &char| {
        let taken = c.width().unwrap_or(0);
        let fits = taken <= left;
        left = left.saturating_sub(taken);
        fits
    };
    let mut out: String = text.chars().take_while(fits).collect();
    if width > 0 {
        out.push('…');
    }
    out
}

/// Such as `0.4s`, `12s` or `2m 05s`.
fn time(taken: Duration) -> String {
    match taken.as_secs() {
        0..10 => format!("{:.1}s", taken.as_secs_f64()),
        seconds @ 10..60 => format!("{seconds}s"),
        seconds => format!("{}m {:02}s", seconds / 60, seconds % 60),
    }
}

/// Shows how a session starts.
pub(crate) struct Teller {
    /// `None` if everything is a plain line.
    fancy: Option<Fancy>,
}

struct Fancy {
    shown: Arc<Mutex<Shown>>,
    /// Closing it ends the thread.
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

struct Shown {
    style: Style,
    step: Option<(String, Instant)>,
    turn: usize,
}

impl Teller {
    /// For a session that is about to start.
    pub fn starting() -> Self {
        Self {
            fancy: Style::of_stderr().map(Fancy::start),
        }
    }

    /// For one that runs already. What Moat says then comes below what the agent has printed, and has to say who it is
    /// from.
    pub fn later() -> Self {
        Self { fancy: None }
    }

    /// Something that takes time begins, and what was before that is done.
    pub fn step(&self, text: &str) {
        match &self.fancy {
            Some(fancy) => fancy.shown().begin(text),
            None => plain(text),
        }
    }

    /// The last step is done.
    pub fn done(&self) {
        if let Some(fancy) = &self.fancy {
            fancy.shown().end(true);
        }
    }

    pub fn say(&self, text: &str) {
        match &self.fancy {
            Some(fancy) => fancy.shown().say(text),
            None => plain(text),
        }
    }

    /// Why the session has failed.
    pub fn fail(&self, text: &str) {
        match &self.fancy {
            Some(fancy) => fancy.shown().fail(text),
            None => plain(text),
        }
    }

    /// The agent gets the terminal, so nothing may be drawn from here on.
    pub fn hand_over(&mut self) {
        self.done();
        self.fancy = None;
    }
}

impl Fancy {
    fn start(style: Style) -> Self {
        let shown = Arc::new(Mutex::new(Shown {
            style,
            step: None,
            turn: 0,
        }));
        let (stop, stopped) = channel();
        let theirs = Arc::clone(&shown);
        let thread = thread::spawn(move || {
            while stopped.recv_timeout(TURN) == Err(RecvTimeoutError::Timeout) {
                theirs.lock().unwrap_or_else(PoisonError::into_inner).turn();
            }
        });
        Self {
            shown,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn shown(&self) -> MutexGuard<'_, Shown> {
        self.shown.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Fancy {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        // It never got to the end.
        self.shown().end(false);
    }
}

/// Back to the start of the line, which is empty then.
const CLEAR: &str = "\r\x1b[2K";

impl Shown {
    fn begin(&mut self, text: &str) {
        self.end(true);
        self.step = Some((text.to_owned(), Instant::now()));
        self.draw();
    }

    fn end(&mut self, well: bool) {
        if let Some((text, since)) = self.step.take() {
            write(&format!(
                "{CLEAR}{}",
                self.style.ended(&text, since.elapsed(), well, size().1)
            ));
        }
    }

    fn say(&mut self, text: &str) {
        let block = self.style.block(Look::Attention, "•", text, size().1);
        let clear = if self.step.is_some() { CLEAR } else { "" };
        write(&format!("{clear}{block}"));
        self.draw();
    }

    fn fail(&mut self, text: &str) {
        self.end(false);
        write(&self.style.block(Look::Bad, "✗", text, size().1));
    }

    fn turn(&mut self) {
        self.turn += 1;
        self.draw();
    }

    fn draw(&self) {
        if let Some((text, since)) = &self.step {
            let sign = TURNING[self.turn % TURNING.len()];
            write(&format!(
                "{CLEAR}{}",
                self.style.running(sign, text, since.elapsed(), size().1)
            ));
        }
    }
}

impl Style {
    /// The line of a step that runs. It never takes two rows, because only one of them would be drawn again.
    fn running(self, sign: &str, text: &str, taken: Duration, cols: usize) -> String {
        // Nobody wants to know about the first second.
        let time = match taken.as_secs() {
            0 => String::new(),
            1..10 => format!("  {}s", taken.as_secs()),
            _ => format!("  {}", time(taken)),
        };
        // The last column stays free: some terminals go on to the next line after it.
        let text = cut(text, cols.saturating_sub(INDENT + time.len() + 1));
        format!(
            "  {} {text}{}",
            self.paint(Look::Attention, sign),
            self.paint(Look::Faint, &time)
        )
    }

    /// The line of a step that is over. What was in brackets was for those who wait.
    fn ended(self, text: &str, taken: Duration, well: bool, cols: usize) -> String {
        let text = text.split_once(" (").map_or(text, |(before, _)| before);
        let (look, sign) = if well { (Look::Good, "✓") } else { (Look::Bad, "✗") };
        let time = format!("  {}", time(taken));
        let text = cut(text, cols.saturating_sub(INDENT + time.len() + 1));
        format!(
            "  {} {text}{}\n",
            self.paint(look, sign),
            self.paint(Look::Faint, &time)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Style = Style { colors: false };

    #[test]
    fn only_a_terminal_that_can_do_it_gets_more_than_lines() {
        for term in [None, Some(""), Some("dumb"), Some("linux")] {
            assert_eq!(Style::new(term, None), None, "{term:?}");
        }
        for (no_color, colors) in [(None, true), (Some(""), true), (Some("1"), false)] {
            assert_eq!(Style::new(Some("xterm"), no_color), Some(Style { colors }));
        }
        assert_eq!(PLAIN.paint(Look::Good, "yes"), "yes");
        assert_eq!(Style { colors: true }.paint(Look::Good, "yes"), "\x1b[32myes\x1b[0m");
    }

    #[test]
    fn remarks_break_between_words() {
        let block = PLAIN.block(Look::Attention, "•", "one two three\nfour", 11);
        assert_eq!(block, "  • one two\n    three\n    four\n");
        assert_eq!(wrap("see /a/long/path now", 6), ["see", "/a/long/path", "now"]);
        assert_eq!(wrap("漢字 漢字", 8), ["漢字", "漢字"]);
        assert_eq!(wrap("a b", 0), ["a", "b"]);
    }

    #[test]
    fn a_step_stays_on_its_line() {
        let long = "preparing the image (the first time, this can take some minutes)";
        for cols in [0, 1, 5, 20, 40, 80] {
            for seconds in [0, 5, 45, 100] {
                let taken = Duration::from_secs(seconds);
                for line in [
                    PLAIN.running("⠋", long, taken, cols),
                    PLAIN.ended(long, taken, true, cols),
                ] {
                    let line = line.replace("\x1b[2m", "").replace("\x1b[0m", "");
                    assert!(cols < 20 || line.trim_end().width() < cols, "{cols}: {line}");
                }
            }
        }
        let ended = PLAIN.ended(long, Duration::from_millis(1240), true, 80);
        assert_eq!(ended, "  ✓ preparing the image\x1b[2m  1.2s\x1b[0m\n");
        assert_eq!(cut("漢字漢字", 6), "漢字…");
    }

    #[test]
    fn times_are_short() {
        for (millis, want) in [(40, "0.0s"), (9_940, "9.9s"), (12_900, "12s"), (125_000, "2m 05s")] {
            assert_eq!(time(Duration::from_millis(millis)), want);
        }
    }
}
