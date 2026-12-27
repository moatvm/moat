//! Finds Moat's own key in what the user types. The agent never gets it, so it can neither notice nor fake what the
//! user does behind it.

use std::fmt;
use std::str::FromStr;

/// The longest sequence that is held back until it is clear what it is.
const MAX_SEQUENCE: usize = 64;
const PASTE: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";

/// A letter or a symbol that is pressed together with Ctrl, or no key at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key(Option<u8>);

impl Default for Key {
    /// Ctrl-Q. Claude Code and Codex do not use it, and it is easy to reach on every keyboard.
    fn default() -> Self {
        Self(Some(b'q'))
    }
}

impl FromStr for Key {
    type Err = String;

    /// `ctrl-q`, `ctrl-]` and so on, or `none`. Not `^` and `_`: many keyboards have them behind Shift, and then the
    /// newer ways of sending keys name another key.
    fn from_str(text: &str) -> Result<Self, String> {
        let text = text.to_ascii_lowercase();
        if text == "none" {
            return Ok(Self(None));
        }
        match text.strip_prefix("ctrl-").map(str::as_bytes) {
            // Terminals send Tab, Enter and Escape for these.
            Some([b'i' | b'j' | b'm' | b'[']) => Err(format!("{text} is the same as another key in most terminals")),
            Some(&[key @ (b'a'..=b'z' | b'\\' | b']')]) => Ok(Self(Some(key))),
            _ => Err(format!("'{text}' is not a key such as ctrl-q, or none")),
        }
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(key) => write!(f, "Ctrl-{}", key.to_ascii_uppercase() as char),
            None => f.write_str("no key"),
        }
    }
}

impl Key {
    /// What a terminal sends for it, unless a program has asked for another way.
    pub fn byte(self) -> Option<u8> {
        self.0.map(|key| key & 0x1f)
    }
}

/// Reads what the terminal sends.
#[derive(Debug)]
pub(crate) struct Keys {
    key: Key,
    /// The start of a sequence.
    pending: Vec<u8>,
    /// The last bytes, whether they were held back or not.
    last: [u8; PASTE.len()],
    /// In a pasted text everything is text.
    pasting: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Meaning {
    /// Moat's key was pressed.
    Ours,
    /// It has to do with Moat's key, but nothing happens: it was released.
    Nothing,
    Other,
}

impl Keys {
    pub fn new(key: Key) -> Self {
        Self {
            key,
            pending: Vec::new(),
            last: [0; PASTE.len()],
            pasting: false,
        }
    }

    /// Appends to `out` what is for the agent. Returns true if Moat's key was pressed; what came after it in `input` is
    /// dropped then. It was not typed as an answer to what the key does.
    pub fn read(&mut self, input: &[u8], out: &mut Vec<u8>) -> bool {
        for &byte in input {
            self.last.rotate_left(1);
            self.last[PASTE.len() - 1] = byte;
            // Also when it has come in pieces, and the first of them was passed on already.
            match self.last.as_slice() {
                PASTE => self.pasting = true,
                PASTE_END => self.pasting = false,
                _ => {}
            }
            if self.pending.is_empty() {
                match byte {
                    0x1b => self.pending.push(byte),
                    _ if !self.pasting && self.key.byte() == Some(byte) => return true,
                    _ => out.push(byte),
                }
                continue;
            }
            if byte == 0x1b {
                self.flush(out);
                self.pending.push(byte);
                continue;
            }
            self.pending.push(byte);
            let complete = match self.pending.as_slice() {
                [_, b'['] => false,
                [_, b'[', ..] => (0x40..=0x7e).contains(&byte),
                _ => true,
            };
            if complete {
                match self.meaning() {
                    Meaning::Ours => {
                        self.pending.clear();
                        return true;
                    }
                    Meaning::Nothing => self.pending.clear(),
                    Meaning::Other => self.flush(out),
                }
            } else if self.pending.len() >= MAX_SEQUENCE {
                self.flush(out);
            }
        }
        false
    }

    /// Whether something is held back. If nothing follows soon, it was a key of its own, such as Escape.
    pub fn waits(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Passes on what is held back.
    pub fn flush(&mut self, out: &mut Vec<u8>) {
        out.append(&mut self.pending);
    }

    /// What the control sequence in `pending` says. Programs can ask the terminal to send keys in one of two other ways:
    /// `CSI key:shifted:base ; modifiers:event u` and `CSI 27 ; modifiers ; key ~`.
    fn meaning(&self) -> Meaning {
        let Some(key) = self.key.0.filter(|_| !self.pasting) else {
            return Meaning::Other;
        };
        let Some((parameters, last)) = self.pending.strip_prefix(b"\x1b[").and_then(|rest| {
            let (last, parameters) = rest.split_last()?;
            Some((std::str::from_utf8(parameters).ok()?, *last))
        }) else {
            return Meaning::Other;
        };
        let parameters: Vec<_> = parameters.split(';').collect();
        let (codes, modifiers) = match (last, parameters.as_slice()) {
            (b'u', [codes, modifiers, ..]) => (*codes, *modifiers),
            (b'~', ["27", modifiers, code]) => (*code, *modifiers),
            _ => return Meaning::Other,
        };
        // The key itself, or the one at the same place on an English keyboard.
        let mut codes = codes.split(':');
        let wanted = Some(u32::from(key));
        let number = |text: Option<&str>| text.and_then(|text| text.parse::<u32>().ok());
        if number(codes.next()) != wanted && number(codes.nth(1)) != wanted {
            return Meaning::Other;
        }
        let mut modifiers = modifiers.split(':');
        // Without Caps Lock and Num Lock.
        let pressed = number(modifiers.next()).unwrap_or(1).saturating_sub(1) & 0x3f;
        match (pressed, number(modifiers.next()).unwrap_or(1)) {
            (4, 3) => Meaning::Nothing,
            (4, _) => Meaning::Ours,
            _ => Meaning::Other,
        }
    }
}

/// Finds the arrows in what is typed into a menu. They can come in pieces, or several at once.
#[derive(Debug, Default)]
pub struct Arrows(Vec<u8>);

impl Arrows {
    const ALL: [&[u8]; 4] = [b"\x1b[A", b"\x1b[B", b"\x1bOA", b"\x1bOB"];

    /// Returns each arrow on its own, and everything else as it came. The start of an arrow is held back: it can also be
    /// Esc.
    pub fn read(&mut self, typed: &[u8]) -> Vec<Vec<u8>> {
        let mut bytes = std::mem::take(&mut self.0);
        bytes.extend_from_slice(typed);
        let mut arrows = Vec::new();
        let mut rest = bytes.as_slice();
        while let Some((arrow, after)) = rest.split_at_checked(3)
            && Self::ALL.contains(&arrow)
        {
            arrows.push(arrow.to_vec());
            rest = after;
        }
        match rest {
            [] => arrows,
            [0x1b] | [0x1b, b'[' | b'O'] => {
                self.0 = rest.to_vec();
                arrows
            }
            _ => vec![bytes],
        }
    }

    /// Whether something is held back.
    pub fn waits(&self) -> bool {
        !self.0.is_empty()
    }

    /// Nothing more has come, so what was held back is no arrow.
    pub fn flush(&mut self) -> Option<Vec<u8>> {
        self.waits().then(|| std::mem::take(&mut self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the agent gets, with a `!` for Moat's key.
    fn read(key: &str, input: &str) -> String {
        let (key, mut whole) = (key.parse().expect("a key"), Vec::new());
        let mut keys = Keys::new(key);
        if keys.read(input.as_bytes(), &mut whole) {
            whole.push(b'!');
        }
        keys.flush(&mut whole);
        // It makes no difference how it is cut into pieces.
        let (mut keys, mut pieces) = (Keys::new(key), Vec::new());
        for byte in input.bytes() {
            if keys.read(&[byte], &mut pieces) {
                pieces.push(b'!');
                break;
            }
        }
        keys.flush(&mut pieces);
        assert_eq!(whole, pieces, "{input:?}");
        String::from_utf8(whole).expect("text")
    }

    #[test]
    fn moats_key_is_found_in_every_form() {
        for (input, want) in [
            ("abc\x11", "abc!"),
            ("a\x11 dropped", "a!"),
            ("\x1b[113;5u", "!"),
            // With lock keys, with the event, on a Russian keyboard, in the older form.
            ("\x1b[113;69u\x1b[113;5u", "!"),
            ("\x1b[113;133u", "!"),
            ("\x1b[113:81;5:1u", "!"),
            ("\x1b[1081::113;5u", "!"),
            ("\x1b[27;5;113~", "!"),
            // Released, which nobody has to know.
            ("\x1b[113;5:3ux", "x"),
        ] {
            assert_eq!(read("ctrl-q", input), want, "{input:?}");
        }
        assert_eq!(read("ctrl-\\", "\x11\x1c"), "\x11!");
        assert_eq!(read("Ctrl-]", "\x1b[93;5u"), "!");
    }

    #[test]
    fn everything_else_is_for_the_agent() {
        for input in [
            "Grüße 日本\r",
            "\x1b",
            "\x1b\x1b",
            "\x1b\x1b[A",
            "\x1bq",
            "\x1b[A\x1bOP\x1b[15~\x1b[1;5C",
            // Without Ctrl, with Shift as well, another key.
            "q\x1b[113u\x1b[113;1u\x1b[113;6u\x1b[112;5u\x1b[27;6;113~\x1b[27;5;112~",
            // Answers of the terminal, the mouse, a sequence that never ends.
            "\x1b[?1;2c\x1b[<0;113;5M\x1b[12;40R\x1b[I",
            "\x1b[113;5",
            // What was pasted is text.
            "\x1b[200~a\x11b\x1b[113;5u\x1b[201~",
        ] {
            assert_eq!(read("ctrl-q", input), input, "{input:?}");
        }
        let long = format!("\x1b[{}u", "1".repeat(1000));
        assert_eq!(read("ctrl-q", &long), long);
        assert_eq!(read("ctrl-q", "\x1b[200~\x11\x1b[201~\x11"), "\x1b[200~\x11\x1b[201~!");
        assert_eq!(read("none", "\x11\x1b[113;5u"), "\x11\x1b[113;5u");
    }

    /// On a slow connection a marker can come in pieces, and what waits is passed on after a while.
    #[test]
    fn the_ends_of_a_pasted_text_are_found_in_pieces() {
        for cut in 1..PASTE.len() {
            let (mut keys, mut out) = (Keys::new(Key::default()), Vec::new());
            for marker in [PASTE, PASTE_END] {
                for part in [&marker[..cut], &marker[cut..]] {
                    assert!(!keys.read(part, &mut out));
                    keys.flush(&mut out);
                }
                assert_eq!(keys.read(b"\x11", &mut out), marker == PASTE_END, "cut at {cut}");
            }
            assert_eq!(out, [PASTE, b"\x11", PASTE_END].concat());
        }
    }

    #[test]
    fn keys_have_names() {
        for (name, shown) in [("ctrl-q", "Ctrl-Q"), ("CTRL-\\", "Ctrl-\\"), ("none", "no key")] {
            assert_eq!(name.parse::<Key>().map(|key| key.to_string()), Ok(shown.to_owned()));
        }
        assert_eq!("ctrl-q".parse(), Ok(Key::default()));
        for name in [
            "", "q", "ctrl-", "ctrl-qq", "ctrl-ä", "ctrl-1", "ctrl-m", "ctrl-[", "ctrl-_", "ctrl-^", "alt-q",
        ] {
            assert!(name.parse::<Key>().is_err(), "{name:?}");
        }
    }

    #[test]
    fn arrows_come_in_pieces_and_several_at_once() {
        // What is read, what comes of it, and what is left when nothing follows.
        type Case = (&'static [&'static str], &'static [&'static str], Option<&'static str>);
        let cases: [Case; 9] = [
            (&["\x1b[A"], &["\x1b[A"], None),
            (&["\x1b", "[A"], &["\x1b[A"], None),
            (&["\x1b", "O", "B"], &["\x1bOB"], None),
            (&["\x1b[A\x1b[A\x1b", "[B"], &["\x1b[A", "\x1b[A", "\x1b[B"], None),
            (&["\x1b"], &[], Some("\x1b")),
            (&["y"], &["y"], None),
            // Whatever else comes at once stays together, so that it counts as pasted.
            (&["\x1b[Ay\r"], &["\x1b[Ay\r"], None),
            (&["\x1b", "y"], &["\x1by"], None),
            (&["\x1b[", "C"], &["\x1b[C"], None),
        ];
        for (typed, want, left) in cases {
            let mut arrows = Arrows::default();
            let keys: Vec<_> = typed.iter().flat_map(|typed| arrows.read(typed.as_bytes())).collect();
            assert_eq!(
                keys,
                want.iter().map(|key| key.as_bytes()).collect::<Vec<_>>(),
                "{typed:?}"
            );
            assert_eq!(arrows.flush().as_deref(), left.map(str::as_bytes), "{typed:?}");
            assert!(!arrows.waits());
        }
    }
}
