//! What the agent's terminal shows, kept so that a terminal that comes later can show it too.
//!
//! What goes in was written by an attacker, so the emulator only gets what [`Filter`] lets through, its size and memory
//! are bounded, and if it panics it starts again with an empty screen instead of ending the session.

use std::borrow::Cow;
use std::panic::{AssertUnwindSafe, catch_unwind};

use avt::ansi::{AnsiMode, DecMode, Function, Parser, SgrOp};
use avt::{Charset, Color, Pen, Row, ScreenKind, Terminal};
use moatvm_proto::WinSize;
use serde::Serialize;
use unicode_width::UnicodeWidthChar;

use crate::terminal::filter::{Asked, Filter};
use crate::terminal::modes::Modes;

/// How many lines above the screen are kept.
const HISTORY: usize = 1000;
/// How much is kept of the answers to a program, in bytes, if nobody takes them.
const MAX_ANSWERS: usize = 1024;
/// The largest terminal the agent gets. It is far larger than any monitor and still a small amount of memory.
const MAX_SIZE: WinSize = WinSize { rows: 500, cols: 1000 };

/// The terminal of an agent.
pub(crate) struct Screen {
    filter: Filter,
    parser: Parser,
    terminal: Terminal,
    size: WinSize,
    /// See [`Screen::answers`].
    answers: String,
}

/// What a page has to draw. It holds text, numbers and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picture {
    pub size: WinSize,
    /// Without what is empty at the end of a line.
    pub rows: Vec<Vec<Run>>,
    /// `None` if it cannot be seen.
    pub cursor: Option<Cursor>,
    /// How many lines there are above and below these.
    pub above: usize,
    pub below: usize,
    /// The mode in which the program wants to know about the mouse: 9, 1000, 1002 or 1003.
    pub mouse: Option<u16>,
    /// Text and background change places on the whole screen.
    pub reverse: bool,
    /// The program has the whole screen, and there is nothing above it.
    pub alternate: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Cursor {
    pub row: usize,
    pub col: usize,
    /// As in `CSI shape SP q`.
    pub shape: u16,
}

/// Characters next to each other that look the same. What is not ASCII is alone, because fonts do not agree how wide it
/// is, and because the direction of writing can change with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Run {
    pub text: String,
    /// In columns.
    pub width: usize,
    /// The colors of the text and of what is behind it: a number of the palette, or `0x1000000` and more for one of its
    /// own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behind: Option<u32>,
    /// The sum of 1 for bold, 2 faint, 4 italic, 8 underlined, 16 blinking, 32 inverse, 64 struck through.
    #[serde(skip_serializing_if = "is_zero")]
    pub style: u8,
}

#[allow(clippy::trivially_copy_pass_by_ref, reason = "serde calls it with a reference")]
fn is_zero(style: &u8) -> bool {
    *style == 0
}

fn runs(row: &Row) -> Vec<Run> {
    let cells = row.cells();
    let end = cells.iter().rposition(|cell| !blank(cell)).map_or(0, |at| at + 1);
    let mut runs: Vec<Run> = Vec::new();
    for cell in cells[..end].iter().filter(|cell| cell.width() > 0) {
        let (pen, char) = (cell.pen(), cell.char());
        let flags = [
            pen.is_bold(),
            pen.is_faint(),
            pen.is_italic(),
            pen.is_underline(),
            pen.is_blink(),
            pen.is_inverse(),
            pen.is_strikethrough(),
        ];
        let style = flags.iter().enumerate().map(|(bit, on)| u8::from(*on) << bit).sum();
        let (color, behind) = (pen.foreground().map(number), pen.background().map(number));
        match runs.last_mut() {
            Some(last)
                if char.is_ascii()
                    && last.text.is_ascii()
                    && (last.color, last.behind, last.style) == (color, behind, style) =>
            {
                last.text.push(char);
                last.width += 1;
            }
            _ => runs.push(Run {
                text: char.to_string(),
                width: cell.width().into(),
                color,
                behind,
                style,
            }),
        }
    }
    runs
}

fn number(color: Color) -> u32 {
    match color {
        Color::Indexed(index) => index.into(),
        Color::RGB(color) => u32::from_be_bytes([1, color.r, color.g, color.b]),
    }
}

/// A size the emulator and the guest can work with.
pub(crate) fn clamp(size: WinSize) -> WinSize {
    WinSize {
        rows: size.rows.clamp(1, MAX_SIZE.rows),
        cols: size.cols.clamp(1, MAX_SIZE.cols),
    }
}

impl Screen {
    pub fn new(size: WinSize) -> Self {
        let size = clamp(size);
        Self {
            filter: Filter::default(),
            parser: Parser::new(),
            terminal: terminal(size),
            size,
            answers: String::new(),
        }
    }

    pub fn size(&self) -> WinSize {
        self.size
    }

    /// Whether what somebody else writes now would not end up behind something the agent has written.
    pub fn is_at_line_start(&self) -> bool {
        self.filter.modes.alternate || self.terminal.cursor().col == 0
    }

    /// Takes output of the agent and appends to `out` what a terminal may get of it. Returns false if the emulator could
    /// not follow and has forgotten what was on the screen.
    #[must_use]
    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>) -> bool {
        let (mut start, mut followed) = (out.len(), true);
        self.filter.asked.clear();
        self.filter.push(input, out);
        // An answer is about what was before the question, whatever comes after it.
        for (at, asked) in std::mem::take(&mut self.filter.asked) {
            // The program waits for the answer also if the emulator has lost the screen.
            followed &= self.feed(&out[start..at]);
            start = at;
            if self.answers.len() < MAX_ANSWERS {
                self.answer(asked);
            }
        }
        self.feed(&out[start..]) && followed
    }

    /// One program has ended, and another one gets the terminal: undoes what the first one has switched on, and goes to
    /// a line of its own. What is on the screen stays. Appends to `out` what a terminal has to get for that.
    pub fn settle(&mut self, out: &mut Vec<u8>) {
        let start = out.len();
        self.filter.reset(out);
        self.feed(&out[start..]);
        if !self.is_at_line_start() {
            self.feed(b"\r\n");
            out.extend_from_slice(b"\r\n");
        }
    }

    /// Gives the emulator what the filter has written: whole characters and sequences.
    fn feed(&mut self, output: &[u8]) -> bool {
        let text = String::from_utf8_lossy(output);
        let (parser, terminal) = (&mut self.parser, &mut self.terminal);
        let columns = self.size.cols;
        let fed = catch_unwind(AssertUnwindSafe(|| {
            for function in parser.feed(&text) {
                // One at a time: lines above the limit are dropped after each.
                terminal.execute(bounded(function, columns));
            }
        }));
        if fed.is_err() {
            self.forget();
        }
        fed.is_ok()
    }

    pub fn resize(&mut self, size: WinSize) {
        let size = clamp(size);
        self.size = size;
        let (cols, rows) = (size.cols.into(), size.rows.into());
        if catch_unwind(AssertUnwindSafe(|| self.terminal.resize(cols, rows))).is_err() {
            self.forget();
        }
    }

    /// Everything a terminal of this size needs to show the same and to behave in the same way. It has to be in the
    /// state after [`Filter::reset`]. With `history` it is a terminal that shows something else so far: that moves up,
    /// and the lines that have left the screen come first.
    pub fn redraw(&mut self, history: bool) -> Vec<u8> {
        match catch_unwind(AssertUnwindSafe(|| self.draw(history))) {
            Ok(out) => out,
            Err(_) => {
                self.forget();
                b"\x1b[H\x1b[2J".to_vec()
            }
        }
    }

    /// What the program has switched on, besides what is on the screen.
    pub fn modes(&self) -> &Modes {
        &self.filter.modes
    }

    /// The answers to what the program has asked its terminal since the last call, in the order of the questions, as
    /// something that is typed.
    pub fn answers(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.answers).into_bytes()
    }

    fn answer(&mut self, asked: Asked) {
        let answer = match asked {
            Asked::Keyboard(flags) => format!("\x1b[?{flags}u"),
            Asked::Status => "\x1b[0n".to_owned(),
            Asked::Cursor => {
                let cursor = self.terminal.cursor();
                let col = cursor.col.min(usize::from(self.size.cols) - 1);
                format!("\x1b[{};{}R", cursor.row + 1, col + 1)
            }
            // A VT220 with colors.
            Asked::Attributes => "\x1b[?62;22c".to_owned(),
        };
        self.answers.push_str(&answer);
    }

    /// The part of the screen and of the lines above it that ends `below` lines above the last one.
    pub fn picture(&self, below: usize) -> Picture {
        let terminal = &self.terminal;
        let rows = usize::from(self.size.rows);
        let alternate = terminal.active_screen_kind() == ScreenKind::Alternate;
        let screen = terminal.screen();
        // An alternate screen has nothing above it. A screen that was drawn again starts with empty lines there.
        let all: Vec<_> = if alternate {
            screen.visible_rows().collect()
        } else {
            screen.all_rows().collect()
        };
        let history = all.len().saturating_sub(rows);
        let empty = all[..history]
            .iter()
            .take_while(|row| row.cells().iter().all(blank))
            .count();
        let above = history - empty;
        let below = below.min(above);
        let start = history - below;
        let cursor = terminal.cursor();
        let is_seen = cursor.visible && cursor.row + below < rows;
        Picture {
            size: self.size,
            rows: all[start..].iter().take(rows).map(|row| runs(row)).collect(),
            cursor: is_seen.then(|| Cursor {
                row: cursor.row + below,
                col: cursor.col.min(usize::from(self.size.cols) - 1),
                shape: self.filter.modes.cursor(),
            }),
            above: above - below,
            below,
            mouse: self.filter.modes.mouse(),
            reverse: self.filter.modes.is_set(5),
            alternate,
        }
    }

    fn forget(&mut self) {
        self.parser = Parser::new();
        self.terminal = terminal(self.size);
    }

    fn draw(&self, history: bool) -> Vec<u8> {
        let mut out = Writer(b"\x1b[?2026h".to_vec());
        let main = self.terminal.primary_screen();
        if history {
            out.write(&format!("\x1b[{};1H", self.size.rows));
            out.write(&"\n".repeat(self.size.rows.into()));
            out.write("\x1b[H");
            // These scroll, so they are written one after the other. Where the text just goes on, the terminal wraps it
            // itself, so that a long address can still be copied in one piece.
            let mut goes_on = None;
            for row in main.all_rows() {
                let starts = row.cells().first().is_some_and(|cell| !blank(cell));
                if goes_on.is_some_and(|goes_on| !(goes_on && starts)) {
                    out.write("\r\n");
                }
                out.row(row);
                goes_on = Some(row.wraps_to_next() && row.cells().last().is_some_and(|cell| !blank(cell)));
            }
        } else {
            out.write("\x1b[H\x1b[2J");
            out.rows(main.visible_rows());
        }
        self.filter.modes.restore_keyboard(false, &mut out.0);

        // What is not on the screen: the cursors, margins, colors to come. The emulator writes that in a form that only
        // it understands in full, so it is translated. Its version of the screens is left out.
        let (mut colors, mut top): (Vec<SgrOp>, _) = (Vec::new(), 1);
        let mut shown = main;
        for function in Parser::new().feed(&self.terminal.dump()) {
            match function {
                Function::Sgr(ops) => colors = ops.as_slice().to_vec(),
                Function::Decset(modes) => match modes.as_slice() {
                    [DecMode::AltScreenBuffer] => {
                        out.write("\x1b[?1049h");
                        if self.terminal.active_screen_kind() == ScreenKind::Alternate {
                            shown = self.terminal.screen();
                            out.rows(shown.visible_rows());
                            self.filter.modes.restore_keyboard(true, &mut out.0);
                        }
                    }
                    [DecMode::AutoWrap] => out.write("\x1b[?7h"),
                    _ => {}
                },
                Function::Decrst(modes) => match modes.as_slice() {
                    [DecMode::AltScreenBuffer] => out.write("\x1b[?1049l"),
                    [DecMode::AutoWrap] => out.write("\x1b[?7l"),
                    [DecMode::TextCursorEnable] => out.write("\x1b[?25l"),
                    _ => {}
                },
                Function::Decsc => {
                    out.colors(&colors);
                    // An empty screen gets the color that is set when it is shown.
                    out.write("\x1b7\x1b[0m");
                }
                Function::Decstbm(first, last) => {
                    top = first;
                    out.write(&format!("\x1b[{first};{last}r"));
                }
                Function::Decrsps(cursor) => {
                    let row = if cursor.origin_mode {
                        // From now on lines count from the margin.
                        out.write("\x1b[?6h");
                        cursor.row.saturating_sub(top) + 1
                    } else {
                        out.write("\x1b[?6l");
                        cursor.row
                    };
                    out.write(&format!("\x1b[{row};{}H", cursor.col));
                    if cursor.pending_wrap {
                        out.wrap(shown.row(usize::from(cursor.row) - 1));
                    }
                }
                Function::Sm(modes) => match modes.as_slice() {
                    [AnsiMode::Insert] => out.write("\x1b[4h"),
                    [AnsiMode::NewLine] => out.write("\x1b[20h"),
                    _ => {}
                },
                Function::Gzd4(Charset::Drawing) => out.write("\x1b(0"),
                Function::G1d4(Charset::Drawing) => out.write("\x1b)0"),
                Function::So => out.write("\x0e"),
                _ => {}
            }
        }
        out.colors(&colors);
        self.filter.modes.restore(&mut out.0);
        out.write("\x1b[?2026l");
        out.0
    }
}

#[allow(clippy::expect_used, reason = "clamp() lets no size of zero through")]
fn terminal(size: WinSize) -> Terminal {
    Terminal::with_scrollback(size.cols.into(), size.rows.into(), Some(HISTORY)).expect("the size is not zero")
}

/// What of a function the emulator gets. It gives every character a column of its own, also those that are drawn on top
/// of the one before, and it writes as many repetitions as it is told to.
fn bounded(function: Function<'_>, columns: u16) -> Function<'_> {
    let on_top = |c: char| !c.is_ascii() && c.width() == Some(0);
    match function {
        Function::Print(text) if text.contains(on_top) => {
            Function::Print(Cow::Owned(text.chars().filter(|&c| !on_top(c)).collect()))
        }
        Function::Rep(count) => Function::Rep(count.min(columns)),
        other => other,
    }
}

struct Writer(Vec<u8>);

impl Writer {
    fn write(&mut self, text: &str) {
        self.0.extend_from_slice(text.as_bytes());
    }

    /// Writes the lines of a screen to where they belong. The screen is empty.
    fn rows<'a>(&mut self, rows: impl Iterator<Item = &'a Row>) {
        for (at, row) in rows.enumerate() {
            if !row.cells().iter().all(blank) {
                self.write(&format!("\x1b[{};1H", at + 1));
                self.row(row);
            }
        }
    }

    /// Writes a line and leaves the colors as they are after a reset. The cursor is in the first column.
    fn row(&mut self, row: &Row) {
        let cells = row.cells();
        let end = cells.iter().rposition(|cell| !blank(cell)).map_or(0, |at| at + 1);
        let mut pen = None;
        for (at, cell) in cells[..end].iter().enumerate() {
            if cell.width() == 0 {
                continue;
            }
            if pen != Some(cell.pen()) {
                pen = Some(cell.pen());
                self.pen(cell.pen());
            }
            self.write(cell.char().encode_utf8(&mut [0; 4]));
            // Terminals do not agree about the width of every character. This way only one line of one is off.
            if cell.width() == 2 && at + 2 < end {
                self.write(&format!("\x1b[{}G", at + 3));
            }
        }
        if pen.is_some() {
            self.write("\x1b[0m");
        }
    }

    /// Puts the cursor behind the last column of `row`, which it is in: the next character goes into the next line. A
    /// terminal gets there only by writing the last character again.
    fn wrap(&mut self, row: Option<&Row>) {
        let cells = row.map_or_default(Row::cells);
        if let Some((at, last)) = cells.iter().enumerate().rfind(|(_, cell)| cell.width() > 0) {
            self.write(&format!("\x1b[{}G", at + 1));
            self.pen(last.pen());
            self.write(last.char().encode_utf8(&mut [0; 4]));
        }
    }

    fn pen(&mut self, pen: &Pen) {
        let mut ops = Vec::new();
        let flags = [
            (pen.is_bold(), SgrOp::SetBoldIntensity),
            (pen.is_faint(), SgrOp::SetFaintIntensity),
            (pen.is_italic(), SgrOp::SetItalic),
            (pen.is_underline(), SgrOp::SetUnderline),
            (pen.is_blink(), SgrOp::SetBlink),
            (pen.is_inverse(), SgrOp::SetInverse),
            (pen.is_strikethrough(), SgrOp::SetStrikethrough),
        ];
        ops.extend(flags.into_iter().filter(|(on, _)| *on).map(|(_, op)| op));
        ops.extend(pen.foreground().map(SgrOp::SetForegroundColor));
        ops.extend(pen.background().map(SgrOp::SetBackgroundColor));
        self.colors(&ops);
    }

    /// Starts from the default colors.
    fn colors(&mut self, ops: &[SgrOp]) {
        let mut text = "\x1b[0".to_owned();
        for op in ops {
            text.push_str(&match op {
                SgrOp::SetBoldIntensity => ";1".to_owned(),
                SgrOp::SetFaintIntensity => ";2".to_owned(),
                SgrOp::SetItalic => ";3".to_owned(),
                SgrOp::SetUnderline => ";4".to_owned(),
                SgrOp::SetBlink => ";5".to_owned(),
                SgrOp::SetInverse => ";7".to_owned(),
                SgrOp::SetStrikethrough => ";9".to_owned(),
                SgrOp::SetForegroundColor(color) => paint(3, *color),
                SgrOp::SetBackgroundColor(color) => paint(4, *color),
                // The others switch something off that is not on.
                _ => String::new(),
            });
        }
        text.push('m');
        self.write(&text);
    }
}

/// The parameters for a color. `ground` is 3 for the text and 4 for what is behind it. The bright ones of the first 16
/// have parameters of their own, which begin with 9 and 10.
fn paint(ground: u8, color: Color) -> String {
    match color {
        Color::Indexed(index @ 0..8) => format!(";{ground}{index}"),
        Color::Indexed(index @ 8..16) => format!(";{}{}", ground + 6, index - 8),
        Color::Indexed(index) => format!(";{ground}8;5;{index}"),
        Color::RGB(color) => format!(";{ground}8;2;{};{};{}", color.r, color.g, color.b),
    }
}

fn blank(cell: &avt::Cell) -> bool {
    cell.char() == ' ' && cell.width() == 1 && cell.pen().is_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: WinSize = WinSize { rows: 6, cols: 20 };

    fn after(input: &[u8]) -> Screen {
        let mut screen = Screen::new(SIZE);
        assert!(screen.push(input, &mut Vec::new()), "{}", input.escape_ascii());
        screen
    }

    /// What can be seen, and what the next output depends on.
    fn state(screen: &Screen) -> (Vec<Vec<avt::Cell>>, String, Vec<String>) {
        let terminal = &screen.terminal;
        let rows = |screen: avt::Screen| {
            let rows = screen.visible_rows().map(|row| row.cells().to_vec());
            rows.collect::<Vec<_>>()
        };
        let mut cells = rows(terminal.screen());
        cells.extend(rows(terminal.primary_screen()));
        let mut colors = String::new();
        let mut hidden = Vec::new();
        let mut margins = (1, u16::MAX);
        for function in Parser::new().feed(&terminal.dump()) {
            match function {
                Function::Print(_) | Function::Rep(_) | Function::Cr | Function::Lf => {}
                Function::Sgr(ops) => colors = format!("{ops:?}"),
                // A switch to the alternate screen saves the cursor in any case.
                Function::Decsc => {
                    while hidden
                        .pop()
                        .is_some_and(|last: String| !last.contains("CursorPresentation"))
                    {}
                }
                Function::Decset(modes) if modes.as_slice() == [DecMode::AutoWrap] => {}
                // Outside of the margins although lines count from them: only a switch of the screens gets a cursor
                // there, and nothing that can be written to a terminal. It is at the margin then.
                Function::Decrsps(mut cursor) if cursor.origin_mode => {
                    cursor.row = cursor.row.clamp(margins.0, margins.1);
                    hidden.push(format!("{cursor:?}"));
                }
                Function::Decstbm(first, last) => {
                    margins = (first, last);
                    hidden.push(format!("{margins:?}"));
                }
                other => hidden.push(format!("{other:?}")),
            }
        }
        (cells, colors, hidden)
    }

    /// Shows `screen` in a terminal that had something else on it.
    fn shown_again(screen: &mut Screen, history: bool) -> Screen {
        let redraw = screen.redraw(history);
        let mut other = Screen::new(screen.size());
        let mut out = Vec::new();
        assert!(other.push(b"$ moat attach\r\nsomething else", &mut out));
        out.clear();
        assert!(other.push(&redraw, &mut out));
        // The terminal of the user gets it through a filter as well.
        assert_eq!(out.escape_ascii().to_string(), redraw.escape_ascii().to_string());
        other
    }

    fn check(input: &[u8]) {
        let mut screen = after(input);
        for history in [true, false] {
            let other = shown_again(&mut screen, history);
            let (want, got) = (state(&screen), state(&other));
            let case = format!("history {history}: {}", input.escape_ascii());
            assert_eq!((&got.1, &got.2), (&want.1, &want.2), "{case}");
            for (at, (got, want)) in got.0.iter().zip(&want.0).enumerate() {
                let text = |cells: &[avt::Cell]| cells.iter().map(avt::Cell::char).collect::<String>();
                assert!(got == want, "line {at}, {case}: {:?}, not {:?}", text(got), text(want));
            }
            assert_eq!(other.filter.modes, screen.filter.modes, "{}", input.escape_ascii());
        }
    }

    #[test]
    fn a_new_terminal_shows_the_same() {
        for input in [
            "",
            "hello\r\n  world",
            "\x1b[1;31mred\x1b[0;4;38;5;200mpink\x1b[48;2;1;2;3m on \x1b[7;9;3;2;5m? ",
            "日本語 🦀 x\r\n1234567890123456789日",
            // The next character wraps.
            "12345678901234567890",
            "123456789012345678日",
            "12345678901234567890\x1b[?7l",
            "123456789012345678901234567890\x1b[31m",
            "1\r\n2\r\n3\r\n4\r\n5\r\n6\r\n7\r\n8",
            "\x1b[2;4r\x1b[?6h\x1b[2;3Hx\x1b[?25l",
            "\x1b[2;4r\x1b[3;3Hx",
            "\x1b[?6h\x1b[?1049h\x1b[2;4r\x1b[?1049l",
            "main\x1b[?1049h\x1b[2;2Halternate\x1b[?1003h\x1b[?1006h\x1b[?2004h\x1b[>1u",
            "main\x1b[>1u\x1b[5;5H\x1b[?1049h\x1b[3;5r\x1b[?6h\x1b[4h\x1b[32mx",
            "\x1b(0lqk\x1b(B|\x0elqk\x1b)0lqk",
            "\x1b[?1h\x1b=\x1b[20h\x1b[5 q\x1b]2;title\x07",
            "\x1b[33m\x1b[3;4H\x1b7\x1b[0m\x1b[H",
        ] {
            check(input.as_bytes());
        }
    }

    /// The program goes on as if nothing had happened.
    #[test]
    fn output_after_that_looks_the_same() {
        for (before, then) in [
            ("12345678901234567890", "x"),
            ("\x1b[33m\x1b[3;4H\x1b7\x1b[0m\x1b[H", "a\x1b8b"),
            ("main\x1b[2;2H\x1b[?1049hx", "\x1b[?1049ly"),
            ("\x1b[2;4r\x1b[4;1Ha", "\nb\nc"),
            ("\x1b(0q", "q\x0eq"),
            ("\x1b[41m\x1b[3;3H", "\x1b[K"),
        ] {
            let mut screen = after(before.as_bytes());
            let mut other = shown_again(&mut screen, true);
            for screen in [&mut screen, &mut other] {
                assert!(screen.push(then.as_bytes(), &mut Vec::new()));
            }
            assert_eq!(state(&other).0, state(&screen).0, "{before:?} {then:?}");
        }
    }

    #[test]
    fn lines_that_have_left_the_screen_come_back_too() {
        let lines: String = (0..HISTORY + 100).map(|n| format!("line {n}\r\n")).collect();
        let mut screen = after(format!("{lines}{}", "https://".repeat(4)).as_bytes());
        let text = |screen: &Screen| screen.terminal.screen().text();
        assert_eq!(text(&screen).len(), HISTORY + usize::from(SIZE.rows) - 1, "bounded");
        let other = shown_again(&mut screen, true);
        assert!(text(&other).ends_with(&text(&screen)[10..]));
        // In one piece, although it takes two lines.
        assert_eq!(text(&other).last().map(|line| line.trim_end().len()), Some(32));
        assert!(!text(&shown_again(&mut screen, false)).contains(&"line 1000".to_owned()));
    }

    /// The lines of a picture, with `|` between runs, and the numbers of what does not look as usual.
    fn drawn(picture: &Picture) -> Vec<String> {
        let run = |run: &Run| {
            let mut text = run.text.clone();
            if (run.color, run.behind, run.style) != (None, None, 0) {
                text += &format!("<{:x?} {:x?} {}>", run.color, run.behind, run.style);
            }
            text
        };
        let rows = picture.rows.iter();
        rows.map(|row| row.iter().map(run).collect::<Vec<_>>().join("|"))
            .collect()
    }

    #[test]
    fn a_picture_has_only_text_and_numbers() {
        let screen =
            after("a b\x1b[1;31mred\x1b[0;4;48;2;1;2;3mx\x1b[0m \u{e9}日\u{202e}<b>\r\n\n  z\x1b[5 q".as_bytes());
        let picture = screen.picture(0);
        let want = [
            "a b|red<Some(1) None 1>|x<None Some(1010203) 8>| |\u{e9}|日|<b>",
            "",
            "  z",
            "",
            "",
            "",
        ];
        assert_eq!(drawn(&picture), want);
        let widths: Vec<_> = picture.rows[0].iter().map(|run| run.width).collect();
        assert_eq!(widths, [3, 3, 1, 1, 1, 2, 3]);
        let cursor = |row, col, shape| Some(Cursor { row, col, shape });
        assert_eq!(picture.cursor, cursor(2, 3, 5));
        assert_eq!((picture.above, picture.below, picture.mouse), (0, 0, None));

        // Behind the last column there is no cell.
        assert_eq!(after(b"12345678901234567890").picture(0).cursor, cursor(0, 19, 0));
        let screen = after(b"\x1b[?25l\x1b[?5h\x1b[?1003h\x1b[?1000h");
        let picture = screen.picture(0);
        assert_eq!(
            (picture.cursor, picture.mouse, picture.reverse),
            (None, Some(1000), true)
        );
    }

    #[test]
    fn a_picture_can_be_of_what_was_before() {
        let lines: String = (1..=10).map(|n| format!("\r\n{n}")).collect();
        let mut screen = after(lines.as_bytes());
        let first = |screen: &Screen, below| {
            let picture = screen.picture(below);
            (drawn(&picture)[0].clone(), picture.above, picture.below)
        };
        // The first line is empty, and so nothing to look at.
        let mut other = Screen::new(SIZE);
        assert!(other.push(&screen.redraw(true), &mut Vec::new()));
        for screen in [&screen, &other] {
            assert_eq!(first(screen, 0), ("5".to_owned(), 4, 0));
            assert_eq!(first(screen, 3), ("2".to_owned(), 1, 3));
            assert_eq!(first(screen, 99), ("1".to_owned(), 0, 4));
        }
        assert_eq!(screen.picture(3).cursor, None);
        assert!(screen.push(b"\x1b[?1049h\x1b[H-", &mut Vec::new()));
        assert_eq!(first(&screen, 3), ("-".to_owned(), 0, 0));
    }

    #[test]
    fn programs_get_an_answer_from_the_terminal() {
        let answers = |input: &str| after(input.as_bytes()).answers().escape_ascii().to_string();
        for (input, want) in [
            ("text\x1b[?1u", ""),
            ("\x1b[c", r"\x1b[?62;22c"),
            ("\x1b[?u\x1b[0c", r"\x1b[?0u\x1b[?62;22c"),
            ("\x1b[>5u\x1b[?u", r"\x1b[?5u"),
            ("\x1b[5n\r\nab\x1b[6n", r"\x1b[0n\x1b[2;3R"),
            ("12345678901234567890\x1b[6n", r"\x1b[1;20R"),
            // Each one gets its own, about how it was then.
            ("\x1b[c\x1b[6n\u{6f22}\x1b[6n\x1b[H", r"\x1b[?62;22c\x1b[1;1R\x1b[1;3R"),
            ("\x1b7\x1b[999;999H\x1b[6n\x1b8", r"\x1b[6;20R"),
            ("\x1b[?u\x1b[>1u", r"\x1b[?0u"),
        ] {
            assert_eq!(answers(input), want, "{input:?}");
        }
        // Not without a limit, and only once.
        let mut screen = after("\x1b[c".repeat(1000).as_bytes());
        assert_eq!(screen.answers().len(), 64 * 9);
        assert!(screen.answers().is_empty());
    }

    #[test]
    fn characters_on_top_of_others_take_no_column() {
        let screen = after("e\u{301}x \u{26a0}\u{fe0f}y".as_bytes());
        assert_eq!(screen.terminal.screen().text()[0].trim_end(), "ex \u{26a0}y");
        assert_eq!(screen.terminal.cursor().col, 5);
    }

    #[test]
    fn a_size_from_outside_is_bounded() {
        for (size, want) in [
            ((0, 0), (1, 1)),
            ((u16::MAX, u16::MAX), (500, 1000)),
            ((24, 80), (24, 80)),
        ] {
            let (rows, cols) = size;
            let mut screen = Screen::new(WinSize { rows, cols });
            screen.resize(WinSize { rows, cols });
            assert_eq!((screen.size().rows, screen.size().cols), want);
            assert_eq!(screen.terminal.size(), (want.1.into(), want.0.into()));
            assert!(!screen.redraw(true).is_empty());
        }
    }

    /// The guest can send anything. It must neither end the session nor take much time or memory, and what comes out for
    /// a new terminal must be harmless and right.
    #[test]
    fn whatever_the_guest_draws_can_be_drawn_again() {
        const PARTS: [&str; 44] = [
            "a",
            "text ",
            "日",
            "e\u{301}",
            "\r\n",
            "\n",
            "\t",
            "\x08",
            "\x1b[H",
            "\x1b[3;5H",
            "\x1b[99;99H",
            "\x1b[A",
            "\x1b[65535B",
            "\x1b[J",
            "\x1b[1J",
            "\x1b[2J",
            "\x1b[3J",
            "\x1b[K",
            "\x1b[2L",
            "\x1b[65535M",
            "\x1b[3P",
            "\x1b[2@",
            "\x1b[2X",
            "\x1b[2S",
            "\x1b[2T",
            "\x1b[2;4r",
            "\x1b[r",
            "\x1b[?6h",
            "\x1b[?6l",
            "\x1b[?7l",
            "\x1b[?7h",
            "\x1b[4h",
            "\x1b[4l",
            "\x1b[?1049h",
            "\x1b[?1049l",
            "\x1b[?47h",
            "\x1b7",
            "\x1b8",
            "\x1b[!p",
            "\x1b[1;44;95m",
            "\x1b[0m",
            "\x1b[65535b",
            "\x1bM",
            "\x1b(0q\x1b(B",
        ];
        let mut seed = 11_u32;
        let mut next = |below: usize| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) as usize % below
        };
        for _ in 0..3000 {
            let input: String = (0..next(40)).map(|_| PARTS[next(PARTS.len())]).collect();
            check(input.as_bytes());
            let mut screen = after(input.as_bytes());
            screen.resize(WinSize {
                rows: next(9) as u16,
                cols: next(30) as u16,
            });
            let _ = shown_again(&mut screen, true);
            let picture = screen.picture(3);
            assert_eq!(picture.rows.len(), usize::from(screen.size().rows), "{input:?}");
        }
    }
}
