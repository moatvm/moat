//! Decides what a program in the VM may do to the user's terminal.
//!
//! A terminal takes commands from what is printed: set the clipboard, answer with text as if the user had typed it,
//! print, download files. The agent's output is written by an attacker, so only what drawing needs gets through. The
//! filter takes every sequence apart and writes only those it knows, whole, so the terminal cannot understand them in
//! another way than it did.

use crate::terminal::modes::Modes;

/// The longest control sequence. Those that draw are far shorter.
const MAX_CSI: usize = 128;
/// How many questions to the terminal are kept until somebody looks. A program waits for the answers, so it has few.
const MAX_ASKED: usize = 64;
/// How much of a title is shown, in bytes.
const MAX_TITLE: usize = 256;

/// The modes with a question mark that a program may set and reset. [`Filter::reset`] has to undo every one of them.
/// 47 and 1047 are older ways to the alternate screen, and what the terminal gets is 1049 (see [`written`]).
/// Not here, among others: 2 (VT52: from then on the terminal reads sequences in another way than this filter), 3 (the
/// width), 69 (left and right margins), 2048 (reports every new size as if typed).
const MODES: [&[u8]; 22] = [
    b"1", b"5", b"6", b"7", b"9", b"25", b"47", b"66", b"1000", b"1002", b"1003", b"1004", b"1005", b"1006", b"1015",
    b"1016", b"1047", b"1048", b"1049", b"2004", b"2026", b"2031",
];
/// The modes without one: insert, and a line feed that is also a carriage return.
const ANSI_MODES: [&[u8]; 2] = [b"4", b"20"];

const ESC: u8 = 0x1b;
const BEL: u8 = 0x07;

/// Takes the output of one program, in pieces of any size. What comes out is made of whole characters and sequences.
#[derive(Debug, Default)]
pub struct Filter {
    state: State,
    /// The sequence or the character so far, without its start.
    pending: Vec<u8>,
    /// What the program has switched on.
    pub(crate) modes: Modes,
    /// Whether the program has no terminal and only prints on this one: see [`Filter::text`].
    text: bool,
    /// Whether text can have a color now.
    colored: bool,
    /// Whether the title is Moat's right now. The program's is only remembered then, in `modes`.
    pub(crate) keeps_title: bool,
    /// What the program has asked the terminal, since somebody has last looked, and how long `out` was then. At most
    /// [`MAX_ASKED`].
    pub(crate) asked: Vec<(usize, Asked)>,
}

/// Questions to a terminal that it answers as if the answer were typed. A real one does that by itself; for the others
/// this says what to answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    /// Which keyboard flags are set: these.
    Keyboard(u16),
    Status,
    /// Where the cursor is.
    Cursor,
    /// What kind of terminal it is. Programs ask this last: with the answer they know that there are no others.
    Attributes,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    /// In a character of more than one byte.
    Utf8 { length: usize },
    /// After `ESC`, with intermediate bytes in `pending`.
    Escape,
    /// After `ESC [`.
    Csi,
    /// After `ESC ]`. `pending` holds the start of it.
    Osc,
    /// In a string nobody gets to see (DCS, SOS, PM, APC).
    Ignored,
    /// After `ESC` in a string: a backslash ends it.
    StringEnd { osc: bool },
}

impl Filter {
    /// For a program that does not have the terminal but whose output ends up on it. It gets text and colors, nothing
    /// else: it could not read the answer to a question, so the user's shell would.
    pub fn text() -> Self {
        Self {
            text: true,
            ..Self::default()
        }
    }

    /// Appends to `out` what of `input` the terminal may get.
    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &byte in input {
            self.byte(byte, out);
        }
    }

    /// Puts the terminal back into the state a shell expects, whatever the program has done to it.
    pub fn reset(&mut self, out: &mut Vec<u8>) {
        self.enter(State::Ground);
        if self.text {
            if std::mem::take(&mut self.colored) {
                out.extend_from_slice(b"\x1b[0m");
            }
            return;
        }
        if std::mem::take(&mut self.modes).alternate {
            // Each screen can have keyboard flags of its own.
            out.extend_from_slice(b"\x1b[<99u\x1b[=0u\x1b[?1049l");
        }
        // A soft reset, which not every terminal knows. Margins and origin mode: they move the cursor, so it is saved
        // around them. Then keys, mouse, focus, paste and synchronized output, colors, the character set, the cursor.
        out.extend_from_slice(
            b"\x1b[!p\x1b7\x1b[r\x1b[?6l\x1b8\x1b[4l\x1b[20l\x1b[?1l\x1b[?5l\x1b[?7h\x1b[?66l\x1b>\x1b[<99u\x1b[=0u\x1b[>4m\
              \x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?1004l\
              \x1b[?2004l\x1b[?2026l\x1b[?2031l\x1b[0m\x1b(B\x1b)B\x0f\x1b[0 q\x1b[?25h",
        );
    }

    fn enter(&mut self, state: State) {
        self.state = state;
        self.pending.clear();
    }

    fn byte(&mut self, byte: u8, out: &mut Vec<u8>) {
        // CAN and SUB end every sequence.
        if matches!(byte, 0x18 | 0x1a) {
            return self.enter(State::Ground);
        }
        match self.state {
            State::Ground => self.ground(byte, out),
            State::Utf8 { length } => self.utf8(byte, length, out),
            State::Escape => self.escape(byte, out),
            State::Csi => match byte {
                0x20..=0x3f if self.pending.len() <= MAX_CSI => self.pending.push(byte),
                0x40..=0x7e => {
                    if self.pending.len() <= MAX_CSI {
                        self.control(byte, out);
                    }
                    self.enter(State::Ground);
                }
                ESC => self.enter(State::Escape),
                0x80.. => self.enter(State::Ground),
                _ => {}
            },
            State::Osc => match byte {
                BEL => self.title(out),
                ESC => self.state = State::StringEnd { osc: true },
                // The number and the semicolon come before a title.
                _ if self.pending.len() < MAX_TITLE + 2 => self.pending.push(byte),
                _ => {}
            },
            State::Ignored if byte == ESC => self.state = State::StringEnd { osc: false },
            State::Ignored => {}
            State::StringEnd { osc } => {
                if osc {
                    self.title(out);
                }
                self.enter(State::Escape);
                if byte == b'\\' {
                    self.state = State::Ground;
                } else {
                    self.byte(byte, out);
                }
            }
        }
    }

    /// A control sequence is complete.
    fn control(&mut self, last: u8, out: &mut Vec<u8>) {
        if self.text {
            let plain = self.pending.iter().all(|b| b.is_ascii_digit() || b";:".contains(b));
            if !plain || !b"mK".contains(&last) {
                return;
            }
            self.colored = true;
        } else if matches!(last, b'h' | b'l') {
            // One sequence can set several modes. Those that are not known are left out.
            let (mark, modes, known) = match self.pending.strip_prefix(b"?") {
                Some(modes) => (b"?".as_slice(), modes, &MODES[..]),
                None => (b"".as_slice(), self.pending.as_slice(), &ANSI_MODES[..]),
            };
            let modes: Vec<_> = modes
                .split(|&b| b == b';')
                .filter(|mode| known.contains(mode))
                .map(|mode| [mark, written(mark, mode)].concat())
                .collect();
            // Each on its own: some terminals take only the first one of several, and then the reset would be wrong.
            for mode in modes {
                self.modes.control(&mode, last);
                out.extend_from_slice(b"\x1b[");
                out.extend_from_slice(&mode);
                out.push(last);
            }
            return;
        } else if !draws(&self.pending, last) {
            return;
        }
        self.modes.control(&self.pending, last);
        out.extend_from_slice(b"\x1b[");
        out.extend_from_slice(&self.pending);
        out.push(last);
        let asked = match (self.pending.as_slice(), last) {
            (b"?", b'u') => Asked::Keyboard(self.modes.keyboard_flags()),
            (b"5", b'n') => Asked::Status,
            (b"6", b'n') => Asked::Cursor,
            (b"" | b"0", b'c') => Asked::Attributes,
            _ => return,
        };
        if self.asked.len() < MAX_ASKED {
            self.asked.push((out.len(), asked));
        }
    }

    fn ground(&mut self, byte: u8, out: &mut Vec<u8>) {
        match byte {
            // They change the character set.
            0x0e | 0x0f if self.text => {}
            // Bell, backspace, tab, line feeds, carriage return, and the two that change the character set.
            BEL..=0x0f | 0x20..=0x7e => out.push(byte),
            ESC => self.enter(State::Escape),
            0xc2..=0xf4 => {
                let length = match byte {
                    0xc2..=0xdf => 2,
                    0xe0..=0xef => 3,
                    _ => 4,
                };
                self.enter(State::Utf8 { length });
                self.pending.push(byte);
            }
            0x80.. => out.extend_from_slice("\u{fffd}".as_bytes()),
            _ => {}
        }
    }

    fn utf8(&mut self, byte: u8, length: usize, out: &mut Vec<u8>) {
        if !(0x80..0xc0).contains(&byte) {
            out.extend_from_slice("\u{fffd}".as_bytes());
            self.enter(State::Ground);
            return self.byte(byte, out);
        }
        self.pending.push(byte);
        if self.pending.len() < length {
            return;
        }
        match std::str::from_utf8(&self.pending) {
            // U+0080 to U+009F are control characters, among them a second way to start every sequence.
            Ok(text) if text.chars().any(char::is_control) => {}
            Ok(text) => out.extend_from_slice(text.as_bytes()),
            Err(_) => out.extend_from_slice("\u{fffd}".as_bytes()),
        }
        self.enter(State::Ground);
    }

    fn escape(&mut self, byte: u8, out: &mut Vec<u8>) {
        match byte {
            ESC => self.enter(State::Escape),
            0x20..=0x2f if self.pending.len() < 4 => self.pending.push(byte),
            b'[' if self.pending.is_empty() => self.enter(State::Csi),
            b']' if self.pending.is_empty() => self.enter(State::Osc),
            b'P' | b'X' | b'^' | b'_' if self.pending.is_empty() => self.enter(State::Ignored),
            0x30..=0x7e => {
                let known = match self.pending.as_slice() {
                    _ if self.text => false,
                    // Save and restore the cursor, keypad modes, move by a line, full reset.
                    [] => b"78=>DEMc".contains(&byte),
                    // ASCII and line drawing.
                    [b'(' | b')'] => b"0B".contains(&byte),
                    _ => false,
                };
                if known {
                    if self.pending.is_empty() {
                        if byte == b'c' && self.modes.alternate {
                            // Not every terminal goes back to the main screen by itself.
                            out.extend_from_slice(b"\x1b[?1049l");
                        }
                        self.modes.escape(byte);
                    }
                    out.push(ESC);
                    out.extend_from_slice(&self.pending);
                    out.push(byte);
                }
                self.enter(State::Ground);
            }
            0x80.. => self.enter(State::Ground),
            _ => {}
        }
    }

    /// An operating system command has ended. Only a new title gets through, as plain text.
    fn title(&mut self, out: &mut Vec<u8>) {
        if let [b'0' | b'2', b';', title @ ..] = self.pending.as_slice()
            && !self.text
        {
            let title: String = String::from_utf8_lossy(title)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            self.modes.set_title(&title);
            if !self.keeps_title {
                out.extend_from_slice(b"\x1b]2;");
                out.extend_from_slice(title.as_bytes());
                out.push(BEL);
            }
        }
        self.enter(State::Ground);
    }
}

/// How a mode is written for the terminal. There are three for the alternate screen, and not every terminal knows them all
/// or takes one back with another. With only one of them it is certain which screen is shown.
fn written<'a>(mark: &[u8], mode: &'a [u8]) -> &'a [u8] {
    match (mark, mode) {
        (b"?", b"47" | b"1047") => b"1049",
        _ => mode,
    }
}

/// Whether a control sequence only draws, or asks something with a fixed answer. Those that set modes are not decided
/// here. Not in the list, among others: `t` (reports the title as if typed, moves the window), `i` (prints), `*y` (reads
/// the screen), `g` (removes the tab stops), `?s` and `?r` (save and restore modes).
fn draws(parameters: &[u8], last: u8) -> bool {
    let start = parameters.iter().position(|b| (0x20..0x30).contains(b));
    let (parameters, intermediate) = parameters.split_at(start.unwrap_or(parameters.len()));
    match (parameters.first(), intermediate) {
        (Some(b'?'), b"") => b"JKmnu".contains(&last),
        // How keys with modifiers are sent. There are others than 4, which nothing here would undo.
        (Some(b'>'), b"") if b"mn".contains(&last) => matches!(parameters, b">4") || parameters.starts_with(b">4;"),
        (Some(b'>'), b"") => b"cqu".contains(&last),
        (Some(b'='), b"") => b"cu".contains(&last),
        (Some(b'<'), b"") => last == b'u',
        (_, b"") => b"@ABCDEFGHIJKLMPSTXZ`abcdefmnrsu".contains(&last),
        // The shape of the cursor; whether a mode is set; soft reset.
        (_, b" ") => last == b'q',
        (_, b"$" | b"!") => last == b'p',
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(input: &[u8]) -> Vec<u8> {
        let mut whole = Vec::new();
        Filter::default().push(input, &mut whole);
        // It makes no difference how the output is cut into pieces.
        let (mut pieces, mut filter) = (Vec::new(), Filter::default());
        for byte in input {
            filter.push(&[*byte], &mut pieces);
        }
        assert_eq!(whole, pieces);
        whole
    }

    /// Without a terminal of its own a program could leave this one in any state, and the answers to its questions would
    /// go to the shell.
    #[test]
    fn output_of_a_program_without_a_terminal_is_text_and_colors() {
        let (mut filter, mut out) = (Filter::text(), Vec::new());
        filter.reset(&mut out);
        filter.push(b"plain\r\n", &mut out);
        filter.reset(&mut out);
        assert_eq!(out, b"plain\r\n", "nothing to undo");
        out.clear();
        filter.push(
            b"\x1b[1;31mred\x1b[K \x1b[?1003h\x1b[?1049h\x1b[?2004h\x1b[6n\x1b[c\x1b[>4;2m\x1b[>0q\x1b[?u\x1b[2J\x1b[5;5H\x1b[r\
              \x1b]0;title\x07\x1bc\x1b(0\x0e\x1b=\x1b[2 q\x1b[?2026$p.",
            &mut out,
        );
        filter.reset(&mut out);
        assert_eq!(out.escape_ascii().to_string(), r"\x1b[1;31mred\x1b[K .\x1b[0m");
    }

    #[test]
    fn only_known_modes_can_be_changed_and_a_reset_undoes_them() {
        for (input, want) in [
            ("\x1b[?25l\x1b[4h\x1b[?1;7l", "\x1b[?25l\x1b[4h\x1b[?1l\x1b[?7l"),
            // The alternate screen has only one name.
            (
                "\x1b[?47h\x1b[?25;1047l\x1b[?1047;47h\x1b[47h",
                "\x1b[?1049h\x1b[?25l\x1b[?1049l\x1b[?1049h\x1b[?1049h",
            ),
            // VT52, in-band resize, margins, 132 columns, a locked keyboard, saved modes, tab stops.
            (
                "\x1b[?2l\x1b[?2048h\x1b[?69h\x1b[?3h\x1b[2h\x1b[?1049s\x1b[?1049r\x1b[3g\x1bHx",
                "x",
            ),
            (
                "\x1b[?12;25h\x1b[?2;1049;2048h\x1b[?02l\x1b[?h\x1b[h",
                "\x1b[?25h\x1b[?1049h",
            ),
            ("\x1b[>1;2m\x1b[>4;2m\x1b[>4n\x1b[>n\x1b[>4h", "\x1b[>4;2m\x1b[>4n"),
        ] {
            assert_eq!(String::from_utf8_lossy(&filter(input.as_bytes())), want, "{input:?}");
        }

        let (mut filter, mut out) = (Filter::default(), Vec::new());
        filter.push(b"\x1b[?1049h", &mut out);
        filter.reset(&mut out);
        let out = String::from_utf8(out).expect("text");
        for mode in MODES {
            let mode = std::str::from_utf8(mode).expect("a number");
            let undone = match mode {
                // Back from the alternate screen; the cursor that is saved with it is no state.
                "47" | "1047" | "1048" => "\x1b[?1049l".to_owned(),
                "7" | "25" => format!("\x1b[?{mode}h"),
                _ => format!("\x1b[?{mode}l"),
            };
            assert!(out.contains(&undone), "{mode}");
        }
        for mode in ANSI_MODES {
            assert!(out.contains(&format!("\x1b[{}l", std::str::from_utf8(mode).expect("a number"))));
        }
    }

    #[test]
    fn drawing_gets_through() {
        for text in [
            "plain text\r\n\ttab\x08\x07",
            "Grüße ✻ 🦀 日本",
            "\x1b[1;31mred\x1b[0m\x1b[38;2;1;2;3m\x1b[4:3m",
            "\x1b[2J\x1b[H\x1b[10;5H\x1b[3A\x1b[K\x1b[?25l\x1b[2 q",
            "\x1b[?1049h\x1b[?2004h\x1b[?1006h\x1b[>1u\x1b[<u\x1b[>4;2m",
            "\x1b[?2026$p\x1b[c\x1b[>0q\x1b[6n",
            "\x1b7\x1b8\x1b(0lqk\x1b(B\x1bM",
        ] {
            assert_eq!(String::from_utf8_lossy(&filter(text.as_bytes())), text);
        }
    }

    #[test]
    fn everything_else_does_not() {
        #[rustfmt::skip]
        let cases: [(&[u8], &str); 24] = [
            // The clipboard, a link, a notification, a file, a color query, the working directory.
            (b"a\x1b]52;c;ZXZpbA==\x07b", "ab"),
            (b"a\x1b]52;c;ZXZpbA==\x1b\\b", "ab"),
            (b"\x1b]8;;http://evil.example\x07text\x1b]8;;\x07", "text"),
            (b"\x1b]9;hi\x07\x1b]1337;File=:AAAA\x07\x1b]11;?\x07\x1b]7;file:///\x07x", "x"),
            // Reports the title, moves the window, prints, reads the screen, reports settings.
            (b"\x1b[21t\x1b[3;0;0t\x1b[5i\x1b[?5i\x1b[1;1;1;1;1;1*y\x1b[1$w\x1b[61\"px", "x"),
            // Device control strings and the like, also when they are cut off by something else.
            (b"\x1bP$q\"p\x1b\\a\x1b_Gf=24;AAAA\x1b\\b\x1b^x\x1b\\c\x1bXx\x1b\\d", "abcd"),
            (b"\x1bPabc\x1b[31mred", "\x1b[31mred"),
            (b"\x1b]52;c;AAAA\x1b[31mred", "\x1b[31mred"),
            (b"\x1b]0;a\x18b", "b"),
            // 8-bit controls, raw and as UTF-8.
            (b"a\x9b21tb", "a\u{fffd}21tb"),
            ("a\u{9b}21t\u{9d}52;c;AA\u{9c}b".as_bytes(), "a21t52;c;AAb"),
            // Switches to 8-bit controls or another encoding; answerback.
            (b"\x1b G\x1b%@\x1b%Gx\x05y", "xy"),
            // Sequences in sequences.
            (b"\x1b[3\x1b[21tx", "x"),
            (b"\x1b\x1b[21tx", "x"),
            (b"\x1b[\x07\x0021tx", "x"),
            (b"\x1b[31\xc2\x9b21tx", "\u{fffd}21tx"),
            // A title is text only.
            (b"\x1b]0;hello\x07x", "\x1b]2;hello\x07x"),
            (b"\x1b]2;a\x01b\xc2\x9b\nc\x1b\\x", "\x1b]2;abc\x07x"),
            // Broken UTF-8.
            (b"\xc3(", "\u{fffd}("),
            (b"\xe2\x82\x1b[31m", "\u{fffd}\x1b[31m"),
            (b"\xed\xa0\x80|\xf5\xff", "\u{fffd}|\u{fffd}\u{fffd}"),
            (b"\xf0\x9f\xa6", ""),
            (b"\x7f\x00\x01", ""),
            (b"\x1b[31", ""),
        ];
        for (input, want) in cases {
            assert_eq!(
                String::from_utf8_lossy(&filter(input)),
                want,
                "{}",
                input.escape_ascii()
            );
        }
    }

    /// While Moat has a question, its hint must stay.
    #[test]
    fn a_title_is_only_remembered_while_moat_needs_it() {
        let (mut filter, mut out) = (Filter::default(), Vec::new());
        filter.keeps_title = true;
        filter.push(b"\x1b]0;nothing\x07a\x1b]2;else\x1b\\b", &mut out);
        assert_eq!(out, b"ab");
        filter.keeps_title = false;
        assert_eq!(filter.modes.title, "else");
        filter.push(b"\x1b]2;again\x07", &mut out);
        assert_eq!(out, b"ab\x1b]2;again\x07");
    }

    #[test]
    fn long_sequences_are_dropped_and_titles_cut() {
        let long = [b"\x1b[".as_slice(), &b"1;".repeat(100_000), b"mx"].concat();
        assert_eq!(filter(&long), b"x");
        let title = [b"\x1b]0;".as_slice(), &b"t".repeat(100_000), b"\x07x"].concat();
        assert!(filter(&title).len() < MAX_TITLE + 10);
    }

    #[test]
    fn a_reset_leaves_the_alternate_screen_only_if_it_is_on() {
        for (input, left) in [
            ("", false),
            ("\x1b[?1049h", true),
            ("\x1b[?25;1049h", true),
            ("\x1b[?1049h\x1b[?1049l", false),
            // By another name, among others, and with a full reset, which some terminals do without going back.
            ("\x1b[?47h", true),
            ("\x1b[?7;1047h", true),
            ("\x1b[?1049h\x1b[?47l\x1b[?1047h", true),
            ("\x1b[?1049h\x1b[?1047l", false),
            ("\x1b[?1049h\x1bc", false),
            // Not switched: this has no question mark.
            ("\x1b[1049h", false),
        ] {
            let (mut filter, mut out) = (Filter::default(), Vec::new());
            filter.push(input.as_bytes(), &mut out);
            out.clear();
            filter.reset(&mut out);
            let text = String::from_utf8(out).expect("text");
            assert_eq!(text.contains("\x1b[?1049l"), left, "{input:?}");
        }
    }

    /// A terminal that knows only 1049, and of several modes in one sequence only the first. Whatever the agent does, it is
    /// back on the main screen at the end.
    #[test]
    fn a_simple_terminal_is_not_left_in_the_alternate_screen() {
        const PARTS: [&str; 9] = [
            "\x1b[?1049h",
            "\x1b[?1049l",
            "\x1b[?47h",
            "\x1b[?47l",
            "\x1b[?1047h",
            "\x1b[?1047l",
            "\x1b[?25;1049h",
            "\x1b[?1049;47l",
            "\x1bc",
        ];
        for number in 0..PARTS.len().pow(4) {
            let input: String = (0..4)
                .map(|at| PARTS[number / PARTS.len().pow(at) % PARTS.len()])
                .collect();
            let (mut filter, mut out) = (Filter::default(), Vec::new());
            filter.push(input.as_bytes(), &mut out);
            filter.reset(&mut out);
            let out = String::from_utf8(out).expect("text");
            let modes = out.split("\x1b[?").filter(|part| part.starts_with("1049"));
            assert!(
                modes.last().is_none_or(|last| last.starts_with("1049l")),
                "{input:?}: {out:?}"
            );
        }
    }

    /// Setting margins and origin mode puts the cursor into the corner, where the shell would write over old lines.
    #[test]
    fn a_reset_keeps_the_cursor_where_it_is() {
        let mut out = Vec::new();
        Filter::default().reset(&mut out);
        let out = String::from_utf8(out).expect("text");
        let (before, rest) = out.split_once("\x1b7").expect("save");
        let (_, after) = rest.split_once("\x1b8").expect("restore");
        for moves in ["\x1b[r", "\x1b[?6l", "\x1b[H", "\x1bc"] {
            assert!(!before.contains(moves) && !after.contains(moves), "{moves:?}");
        }
    }

    /// Whatever comes in, what goes out goes through again unchanged.
    #[test]
    fn output_is_stable() {
        const BYTES: &[u8] = b"\x1b\x1b[]P\\;?0125$ *thlmy\x07\xc2\x9b";
        let mut seed = 7_u32;
        for _ in 0..2000 {
            let input: Vec<u8> = (0..200)
                .map(|_| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let r = (seed >> 16) as usize;
                    // Mostly the bytes that matter.
                    if r % 4 == 0 {
                        (r >> 2) as u8
                    } else {
                        BYTES[r % BYTES.len()]
                    }
                })
                .collect();
            let once = filter(&input);
            assert_eq!(filter(&once), once, "{}", input.escape_ascii());
        }
    }
}
