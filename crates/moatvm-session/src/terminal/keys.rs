//! Finds Moat's own key in what the user types. The agent never gets it, so it can neither notice nor fake what the
//! user does behind it.

use std::fmt;
use std::str::FromStr;

use crate::terminal::fence::Place;

/// Goes back to the agent.
pub(crate) const BACK: u8 = 0x1b;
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

    /// Appends to `out` what is for the agent. If Moat's key was pressed, this returns how much of `input` that took: the
    /// rest was not typed as an answer to what the key does. Where the cursor is, the terminal says to whoever has asked;
    /// if that was Moat, `is_ours` says so, and the agent does not get it.
    pub fn read(&mut self, input: &[u8], out: &mut Vec<u8>, mut is_ours: impl FnMut(Place) -> bool) -> Option<usize> {
        for (at, &byte) in input.iter().enumerate() {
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
                    _ if !self.pasting && self.key.byte() == Some(byte) => return Some(at + 1),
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
                        return Some(at + 1);
                    }
                    Meaning::Nothing => self.pending.clear(),
                    Meaning::Other if cursor(&self.pending).is_some_and(&mut is_ours) => self.pending.clear(),
                    Meaning::Other => self.flush(out),
                }
            } else if self.pending.len() >= MAX_SEQUENCE {
                self.flush(out);
            }
        }
        None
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

/// What the control sequence `CSI row ; column R` says.
fn cursor(sequence: &[u8]) -> Option<Place> {
    let place = sequence.strip_prefix(b"\x1b[")?.strip_suffix(b"R")?;
    let (row, col) = std::str::from_utf8(place).ok()?.split_once(';')?;
    Some((row.parse().ok()?, col.parse().ok()?))
}

/// What comes from the terminal while Moat's menu is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pressed {
    Up,
    Down,
    Key(u8),
    /// Nobody has pressed that: the terminal says where the cursor is.
    Cursor(Place),
}

/// Finds the keys in what the terminal sends while Moat's menu is shown.
///
/// The agent can have asked the terminal something just before, and the answers end in letters that are keys of the
/// menu. They can come late and in pieces of any size. So this takes every sequence apart as a terminal does with what
/// it gets, and remembers where it is for as long as it takes: nothing in a sequence is ever a key.
#[derive(Debug, Default)]
pub(crate) struct MenuKeys {
    state: Sequence,
    /// The control sequence so far.
    pending: Vec<u8>,
    /// In a pasted text there are no keys.
    pasting: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Sequence {
    #[default]
    None,
    /// After `ESC`, which can also be a key of its own.
    Escape,
    /// After `ESC` and something that only another byte completes.
    Longer,
    /// After `ESC [`.
    Control,
    /// In a string, which has any length (DCS, OSC, SOS, PM, APC).
    Text,
    /// After `ESC` in a string: a backslash ends it.
    TextEnd,
    /// The mouse in its oldest form: so many characters come after the control sequence.
    Mouse(u8),
}

impl MenuKeys {
    /// Several keys at once were not typed, but pasted, and are left out. Only arrows can come faster than they are read.
    pub fn read(&mut self, input: &[u8]) -> Vec<Pressed> {
        let mut pressed: Vec<_> = input.iter().filter_map(|&byte| self.byte(byte)).collect();
        let count = |is: fn(&Pressed) -> bool| pressed.iter().filter(|pressed| is(pressed)).count();
        let keys = count(|pressed| matches!(pressed, Pressed::Key(_)));
        let arrows = count(|pressed| matches!(pressed, Pressed::Up | Pressed::Down));
        if keys > 1 || keys == 1 && arrows > 0 {
            pressed.retain(|pressed| matches!(pressed, Pressed::Cursor(_)));
        }
        pressed
    }

    /// Nothing more has come for a while. If the last byte was an `ESC`, it was the key. Any other sequence goes on
    /// whenever the rest of it comes.
    pub fn pause(&mut self) -> Option<Pressed> {
        matches!(self.state, Sequence::Escape | Sequence::TextEnd).then(|| {
            self.state = Sequence::None;
            Pressed::Key(BACK)
        })
    }

    fn byte(&mut self, byte: u8) -> Option<Pressed> {
        match (self.state, byte) {
            (Sequence::Text, 0x1b) => self.state = Sequence::TextEnd,
            (Sequence::TextEnd, b'\\') => self.state = Sequence::None,
            // It cuts off every other sequence. After one in a string the next byte can also start something new.
            (_, 0x1b) => self.state = Sequence::Escape,
            (Sequence::None, _) => return (!self.pasting).then_some(Pressed::Key(byte)),
            // These end every sequence.
            (_, 0x18 | 0x1a) => self.state = Sequence::None,
            (Sequence::Escape | Sequence::TextEnd, _) => {
                self.pending.clear();
                self.state = match byte {
                    b'[' => Sequence::Control,
                    b']' | b'P' | b'X' | b'^' | b'_' => Sequence::Text,
                    b'O' | b'N' | 0x20..=0x2f => {
                        self.pending.push(byte);
                        Sequence::Longer
                    }
                    // A key together with Alt.
                    _ => Sequence::None,
                };
            }
            (Sequence::Longer, 0x20..=0x2f) => {}
            (Sequence::Longer, _) => {
                self.state = Sequence::None;
                return match (self.pending.as_slice(), byte) {
                    (b"O", b'A') => Some(Pressed::Up),
                    (b"O", b'B') => Some(Pressed::Down),
                    _ => None,
                };
            }
            (Sequence::Control, 0x40..=0x7e) => {
                self.state = Sequence::None;
                return self.control(byte);
            }
            (Sequence::Control, _) => {
                // What is longer means nothing here, but goes on to its end.
                if self.pending.len() < MAX_SEQUENCE {
                    self.pending.push(byte);
                }
            }
            (Sequence::Text, 0x07) => self.state = Sequence::None,
            (Sequence::Text, _) => {}
            // The rest of a character.
            (Sequence::Mouse(_), 0x80..=0xbf) => {}
            (Sequence::Mouse(left), _) => {
                self.state = match left {
                    0 | 1 => Sequence::None,
                    _ => Sequence::Mouse(left - 1),
                };
            }
        }
        None
    }

    /// A control sequence is complete.
    fn control(&mut self, last: u8) -> Option<Pressed> {
        match (self.pending.as_slice(), last) {
            (b"", b'A') => return Some(Pressed::Up),
            (b"", b'B') => return Some(Pressed::Down),
            (b"", b'M') => self.state = Sequence::Mouse(3),
            (b"200", b'~') => self.pasting = true,
            (b"201", b'~') => self.pasting = false,
            (_, b'R') => {
                let sequence = [b"\x1b[", self.pending.as_slice(), b"R"].concat();
                return cursor(&sequence).map(Pressed::Cursor);
            }
            _ => {}
        }
        None
    }
}

/// Finds the arrows in what is typed into a menu before there is an agent. They can come in pieces, or several at once.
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
        if keys.read(input.as_bytes(), &mut whole, |_| false).is_some() {
            whole.push(b'!');
        }
        keys.flush(&mut whole);
        // It makes no difference how it is cut into pieces.
        let (mut keys, mut pieces) = (Keys::new(key), Vec::new());
        for byte in input.bytes() {
            if keys.read(&[byte], &mut pieces, |_| false).is_some() {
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
                    assert_eq!(keys.read(part, &mut out, |_| false), None);
                    keys.flush(&mut out);
                }
                let ours = keys.read(b"\x11", &mut out, |_| false).is_some();
                assert_eq!(ours, marker == PASTE_END, "cut at {cut}");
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
    fn the_agent_does_not_get_what_the_terminal_says_to_moat() {
        let (mut keys, mut out) = (Keys::new(Key::default()), Vec::new());
        let input = b"\x1b[3;7R\x1b[5;9R\x1b[?3;7R\x11\x1b[?2026;2$";
        assert_eq!(keys.read(input, &mut out, |place| place == (3, 7)), Some(20));
        assert_eq!(out, b"\x1b[5;9R\x1b[?3;7R");
    }

    /// Everything that a terminal answers to what [`crate::Filter`] lets through, and what else is not a key.
    const NO_KEYS: [&[u8]; 16] = [
        b"\x1b[?2026;2$y",
        b"\x1b[4;2$y",
        b"\x1b[0n",
        b"\x1b[?1;2c",
        b"\x1b[>0;276;0c",
        b"\x1b[=0;1x",
        b"\x1b[?5u",
        b"\x1b[?13n",
        b"\x1bP>|xterm(390)y\x1b\\",
        b"\x1bP!|00000000\x1b\\",
        b"\x1b]11;rgb:0000/yyyy\x07",
        b"\x1b]11;rgb:0000/yyyy\x1b\\",
        b"\x1b[<35;1;2M",
        // The oldest form of the mouse, in column and row 89, and in the one with larger characters.
        b"\x1b[M yy",
        b"\x1b[M \xc3\xb9y",
        b"\x1b[200~y\x1b[201~",
    ];

    /// The attack: replies come while the menu is shown, on a slow connection in pieces, with pauses between them.
    #[test]
    fn nothing_that_the_terminal_says_is_a_key_however_it_is_cut() {
        for reply in NO_KEYS {
            for first in 1..reply.len() {
                for second in first..reply.len() {
                    // A pause there is no different from the key Esc, which only closes the menu.
                    let is_escape = |cut: usize| reply[cut - 1] == 0x1b;
                    let mut keys = MenuKeys::default();
                    for part in [&reply[..first], &reply[first..second], &reply[second..]] {
                        assert_eq!(keys.read(part), [], "{}", reply.escape_ascii());
                        if !is_escape(first) && !is_escape(second) {
                            assert_eq!(keys.pause(), None, "{}", reply.escape_ascii());
                        }
                    }
                    // Right after it the user's key counts.
                    assert_eq!(keys.read(b"y"), [Pressed::Key(b'y')], "{}", reply.escape_ascii());
                }
            }
        }
        let mut keys = MenuKeys::default();
        let all = NO_KEYS.concat();
        for part in all.repeat(3).chunks(7) {
            assert_eq!(keys.read(part), []);
        }
        // Far longer than anything that is kept.
        let mut keys = MenuKeys::default();
        for _ in 0..1000 {
            assert_eq!(keys.read(b"\x1b[1;1"), []);
            for _ in 0..100 {
                assert_eq!(keys.read(b";1"), []);
            }
            assert_eq!(keys.read(b"y"), []);
        }
        assert!(keys.pending.len() <= MAX_SEQUENCE);
    }

    #[test]
    fn keys_of_the_menu() {
        use Pressed::{Cursor, Down, Up};
        // What is read, what comes of it, and what is left when nothing follows.
        type Case = (&'static [&'static str], &'static [Pressed], bool);
        const Y: Pressed = Pressed::Key(b'y');
        let cases: [Case; 16] = [
            (&["y"], &[Y], false),
            (&["y", "y"], &[Y, Y], false),
            (&["\x1b[A"], &[Up], false),
            (&["\x1b", "[A"], &[Up], false),
            (&["\x1b", "O", "B"], &[Down], false),
            (&["\x1b[A\x1b[A\x1b", "[B"], &[Up, Up, Down], false),
            (&["\x1b"], &[], true),
            (&["\x1b\x1b"], &[], true),
            // Pasted, or with Alt.
            (&["yy"], &[], false),
            (&["\x1b[Ay\r"], &[], false),
            (&["\x1b", "y"], &[], false),
            (&["\x1b[200~", "y", "\x1b[201~", "y"], &[Y], false),
            // Something that is not finished takes the next key with it, and is over then.
            (&["\x1b[12", "y", "y"], &[Y], false),
            (&["\x1b]12", "y", "\x1b"], &[], true),
            // Other arrows.
            (&["\x1b[1;5A\x1b[C"], &[], false),
            (&["\x1b[12;40Ry"], &[Cursor((12, 40)), Y], false),
        ];
        for (typed, want, escape) in cases {
            let mut keys = MenuKeys::default();
            let pressed: Vec<_> = typed.iter().flat_map(|typed| keys.read(typed.as_bytes())).collect();
            assert_eq!(pressed, want, "{typed:?}");
            assert_eq!(keys.pause(), escape.then_some(Pressed::Key(BACK)), "{typed:?}");
            assert_eq!(keys.pause(), None, "{typed:?}");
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
