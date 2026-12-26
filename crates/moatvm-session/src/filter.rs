//! Decides what a program in the VM may do to the user's terminal.
//!
//! A terminal takes commands from what is printed: set the clipboard, answer with text as if the user had typed it,
//! print, download files. The agent's output is written by an attacker, so only what drawing needs gets through. The
//! filter takes every sequence apart and writes only those it knows, whole, so the terminal cannot understand them in
//! another way than it did.

/// The longest control sequence. Those that draw are far shorter.
const MAX_CSI: usize = 128;
/// How much of a title is shown, in bytes.
const MAX_TITLE: usize = 256;

const ESC: u8 = 0x1b;
const BEL: u8 = 0x07;

/// Takes the output of one program, in pieces of any size.
#[derive(Debug, Default)]
pub struct Filter {
    state: State,
    /// The sequence or the character so far, without its start.
    pending: Vec<u8>,
    /// Whether the program has switched to the alternate screen.
    alternate: bool,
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
    /// Appends to `out` what of `input` the terminal may get.
    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &byte in input {
            self.byte(byte, out);
        }
    }

    /// Puts the terminal back into the state a shell expects, whatever the program has done to it.
    pub fn reset(&mut self, out: &mut Vec<u8>) {
        if std::mem::take(&mut self.alternate) {
            out.extend_from_slice(b"\x1b[?1049l");
        }
        // A soft reset, which not every terminal knows. Margins and origin mode: they move the cursor, so it is saved
        // around them. Then keys, mouse, focus, paste and synchronized output, colors, the character set, the cursor.
        out.extend_from_slice(
            b"\x1b[!p\x1b7\x1b[r\x1b[?6l\x1b8\x1b[2l\x1b[4l\x1b[20l\x1b[?1l\x1b[?5l\x1b[?7h\x1b>\x1b[<99u\x1b[=0u\x1b[>4m\
              \x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?1004l\
              \x1b[?2004l\x1b[?2026l\x1b[?2031l\x1b[?9001l\x1b[0m\x1b(B\x0f\x1b[?25h",
        );
        self.state = State::Ground;
        self.pending.clear();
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
                    if self.pending.len() <= MAX_CSI && draws(&self.pending, byte) {
                        self.note_screen(byte);
                        out.extend_from_slice(b"\x1b[");
                        out.extend_from_slice(&self.pending);
                        out.push(byte);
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

    fn ground(&mut self, byte: u8, out: &mut Vec<u8>) {
        match byte {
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
                    // Save and restore the cursor, keypad modes, move by a line, set a tab stop, full reset.
                    [] => b"78=>DEHMc".contains(&byte),
                    // ASCII and line drawing.
                    [b'(' | b')'] => b"0B".contains(&byte),
                    _ => false,
                };
                if known {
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
        if let [b'0' | b'2', b';', title @ ..] = self.pending.as_slice() {
            let title: String = String::from_utf8_lossy(title)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            out.extend_from_slice(b"\x1b]2;");
            out.extend_from_slice(title.as_bytes());
            out.push(BEL);
        }
        self.enter(State::Ground);
    }

    fn note_screen(&mut self, last: u8) {
        if let (Some(modes), b'h' | b'l') = (self.pending.strip_prefix(b"?"), last)
            && modes
                .split(|&b| b == b';')
                .any(|mode| matches!(mode, b"47" | b"1047" | b"1049"))
        {
            self.alternate = last == b'h';
        }
    }
}

/// Whether a control sequence only draws, sets a mode, or asks something with a fixed answer. Not in the list, among
/// others: `t` (reports the title as if typed, moves the window), `i` (prints), `*y` (reads the screen).
fn draws(parameters: &[u8], last: u8) -> bool {
    let start = parameters.iter().position(|b| (0x20..0x30).contains(b));
    let (parameters, intermediate) = parameters.split_at(start.unwrap_or(parameters.len()));
    match (parameters.first(), intermediate) {
        (Some(b'<' | b'=' | b'>' | b'?'), b"") => b"JKchlmnqrsu".contains(&last),
        (_, b"") => b"@ABCDEFGHIJKLMPSTXZ`abcdefghlmnrsu".contains(&last),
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
            // Not switched: this has no question mark.
            ("\x1b[1049h", false),
        ] {
            let (mut filter, mut out) = (Filter::default(), Vec::new());
            filter.push(input.as_bytes(), &mut out);
            out.clear();
            filter.reset(&mut out);
            assert_eq!(out.starts_with(b"\x1b[?1049l"), left, "{input:?}");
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
