//! What a terminal sends for the keys and the mouse. A page in a browser knows only which key was pressed; what that
//! is for the program depends on what the program has switched on ([`Modes`]).

use std::fmt::Write;

use moatvm_proto::WinSize;
use serde::Deserialize;

use crate::terminal::modes::Modes;

/// The longest name of a key. The names are those of `KeyboardEvent.key`.
const MAX_NAME: usize = 32;

/// Something the user does in a page that shows the terminal.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Typed {
    /// Characters, as the keyboard makes them.
    Text(String),
    /// A key that makes no character, or one that is pressed with others.
    Key(Pressed),
    Paste(String),
    Mouse(Mouse),
    /// Whether the page has the keyboard now.
    Focus(bool),
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Pressed {
    /// Such as `ArrowUp` or `c`.
    pub key: String,
    #[serde(flatten)]
    pub with: Modifiers,
}

/// The keys that are held.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Modifiers {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct Mouse {
    pub action: Action,
    /// The left one is 0, the middle one 1, the right one 2. `None` if the mouse moves without one.
    #[serde(default)]
    pub button: Option<u8>,
    pub row: u16,
    pub col: u16,
    #[serde(flatten)]
    pub with: Modifiers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Down,
    Up,
    Move,
    /// So many lines, up if it is negative.
    Wheel(i16),
}

/// The most lines that one turn of the wheel moves.
const MAX_WHEEL: u16 = 50;

/// What the program gets for this. Nothing if it has not asked for it, or if there is no such key.
pub(crate) fn encode(typed: &Typed, modes: &Modes, size: WinSize) -> Vec<u8> {
    let text = match typed {
        Typed::Text(text) => text.chars().map(|c| character(c, modes)).collect(),
        Typed::Key(pressed) => key(pressed, modes),
        Typed::Paste(text) => paste(text, modes),
        Typed::Mouse(event) => return mouse(*event, modes, size),
        Typed::Focus(on) if modes.is_set(1004) => format!("\x1b[{}", if *on { 'I' } else { 'O' }),
        Typed::Focus(_) => String::new(),
    };
    text.into_bytes()
}

/// Whether programs get every key as a sequence.
fn all_as_sequences(modes: &Modes) -> bool {
    modes.keyboard_flags() & 8 != 0
}

fn character(c: char, modes: &Modes) -> String {
    match c {
        '\n' | '\r' => named("Enter", Modifiers::default(), modes),
        '\t' => named("Tab", Modifiers::default(), modes),
        _ if c.is_control() => String::new(),
        _ if all_as_sequences(modes) => with_modifiers(c, Modifiers::default()),
        _ => c.to_string(),
    }
}

/// Pasted text has no control characters: they would be keys that the user did not see.
fn paste(text: &str, modes: &Modes) -> String {
    let text = text.replace("\r\n", "\r").replace('\n', "\r");
    let text: String = text
        .chars()
        .filter(|&c| !c.is_control() || c == '\r' || c == '\t')
        .collect();
    if modes.is_set(2004) {
        format!("\x1b[200~{text}\x1b[201~")
    } else {
        text
    }
}

impl Modifiers {
    /// As in all sequences: 1 and more.
    fn number(self) -> u8 {
        1 + u8::from(self.shift) + 2 * u8::from(self.alt) + 4 * u8::from(self.ctrl)
    }

    fn any(self) -> bool {
        self.number() > 1
    }
}

fn key(pressed: &Pressed, modes: &Modes) -> String {
    if pressed.key.len() > MAX_NAME {
        return String::new();
    }
    let mut chars = pressed.key.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if !c.is_control() => combination(c, pressed.with, modes),
        _ => named(&pressed.key, pressed.with, modes),
    }
}

/// A character that is pressed with Ctrl or Alt.
fn combination(c: char, with: Modifiers, modes: &Modes) -> String {
    if !with.ctrl && !with.alt {
        return character(c, modes);
    }
    if modes.keyboard_flags() != 0 {
        return with_modifiers(c, with);
    }
    if modes.other_keys() >= 2 {
        return format!("\x1b[27;{};{}~", with.number(), u32::from(c));
    }
    let code = match c {
        _ if !with.ctrl => c.to_string(),
        'a'..='z' | 'A'..='Z' | '@' | '[' | '\\' | ']' | '^' | '_' => char::from(c as u8 & 0x1f).to_string(),
        // Where they are on a keyboard, or what xterm has always sent for them.
        ' ' | '2' => "\0".to_owned(),
        '3' => "\x1b".to_owned(),
        '4' => "\x1c".to_owned(),
        '5' => "\x1d".to_owned(),
        '6' => "\x1e".to_owned(),
        '7' | '/' | '-' => "\x1f".to_owned(),
        '8' | '?' => "\x7f".to_owned(),
        _ => c.to_string(),
    };
    if with.alt { format!("\x1b{code}") } else { code }
}

/// In the way of the keyboard flags. The key is named without Shift.
fn with_modifiers(c: char, with: Modifiers) -> String {
    let lower = c.to_lowercase().next().unwrap_or(c);
    let with = Modifiers {
        shift: with.shift || lower != c,
        ..with
    };
    sequence(lower.into(), 'u', with)
}

/// `CSI number last`, with the modifiers if there are some.
fn sequence(number: u32, last: char, with: Modifiers) -> String {
    if with.any() {
        format!("\x1b[{number};{}{last}", with.number())
    } else {
        format!("\x1b[{number}{last}")
    }
}

fn named(name: &str, with: Modifiers, modes: &Modes) -> String {
    let flags = modes.keyboard_flags();
    let plain = match name {
        "Enter" => Some(13),
        "Tab" => Some(9),
        "Backspace" => Some(127),
        "Escape" => Some(27),
        _ => None,
    };
    if let Some(code) = plain {
        // Without modifiers the first three stay as they are, so that a shell can be used after a program that has
        // forgotten to switch this off.
        if all_as_sequences(modes) || flags != 0 && (with.any() || code == 27) {
            return sequence(code, 'u', with);
        }
        if modes.other_keys() != 0 && with.any() && !(code == 9 && with.number() == 2) {
            return format!("\x1b[27;{};{code}~", with.number());
        }
        let text = match code {
            9 if with.shift => "\x1b[Z",
            13 => "\r",
            9 => "\t",
            27 => "\x1b",
            _ if with.ctrl => "\x08",
            _ => "\x7f",
        };
        return if with.alt {
            format!("\x1b{text}")
        } else {
            text.to_owned()
        };
    }
    let (number, last) = match name {
        "ArrowUp" => (1, 'A'),
        "ArrowDown" => (1, 'B'),
        "ArrowRight" => (1, 'C'),
        "ArrowLeft" => (1, 'D'),
        "End" => (1, 'F'),
        "Home" => (1, 'H'),
        "F1" => (1, 'P'),
        "F2" => (1, 'Q'),
        // The usual one looks like the answer where the cursor is.
        "F3" if flags != 0 => (13, '~'),
        "F3" => (1, 'R'),
        "F4" => (1, 'S'),
        "Insert" => (2, '~'),
        "Delete" => (3, '~'),
        "PageUp" => (5, '~'),
        "PageDown" => (6, '~'),
        "F5" => (15, '~'),
        "F6" => (17, '~'),
        "F7" => (18, '~'),
        "F8" => (19, '~'),
        "F9" => (20, '~'),
        "F10" => (21, '~'),
        "F11" => (23, '~'),
        "F12" => (24, '~'),
        _ => return String::new(),
    };
    if with.any() || last == '~' {
        return sequence(number, last, with);
    }
    let is_cursor = !name.starts_with('F');
    let in_ss3 = flags == 0 && (!is_cursor || modes.is_set(1));
    format!("\x1b{}{last}", if in_ss3 { 'O' } else { '[' })
}

fn mouse(event: Mouse, modes: &Modes, size: WinSize) -> Vec<u8> {
    let with = event.with;
    let Some(mode) = modes.mouse() else {
        let Action::Wheel(lines) = event.action else {
            return Vec::new();
        };
        // As terminals do it on a screen that cannot be moved up or down.
        if !modes.alternate {
            return Vec::new();
        }
        let name = if lines < 0 { "ArrowUp" } else { "ArrowDown" };
        let key = named(name, Modifiers::default(), modes);
        return key.repeat(lines.unsigned_abs().min(MAX_WHEEL).into()).into_bytes();
    };
    let button = event.button.map(|button| button.min(2));
    let (code, times) = match (event.action, button) {
        (Action::Down, Some(button)) => (button, 1),
        (Action::Up, Some(button)) if mode != 9 => (button, 1),
        (Action::Move, Some(button)) if mode >= 1002 => (32 + button, 1),
        (Action::Move, None) if mode == 1003 => (32 + 3, 1),
        (Action::Wheel(lines), _) if mode != 9 => (64 + u8::from(lines > 0), lines.unsigned_abs().min(MAX_WHEEL)),
        _ => return Vec::new(),
    };
    let held = 4 * u8::from(with.shift) + 8 * u8::from(with.alt) + 16 * u8::from(with.ctrl);
    let code = if mode == 9 { code } else { code + held };
    let (row, col) = (event.row.min(size.rows - 1) + 1, event.col.min(size.cols - 1) + 1);
    let is_up = event.action == Action::Up;
    let mut out = Vec::new();
    if modes.is_set(1006) {
        let mut text = String::new();
        let _ = write!(text, "\x1b[<{code};{col};{row}{}", if is_up { 'm' } else { 'M' });
        out.extend_from_slice(text.as_bytes());
    } else if modes.is_set(1016) {
        // It wants pixels, and nobody here knows them.
        return Vec::new();
    } else if let (Ok(col), Ok(row)) = (u8::try_from(col + 32), u8::try_from(row + 32)) {
        // The oldest way does not say which button was let go, and has no room for a large terminal.
        let code = if is_up { 3 + held } else { code };
        out.extend_from_slice(&[0x1b, b'[', b'M', code + 32, col, row]);
    }
    out.repeat(times.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Filter;

    const SIZE: WinSize = WinSize { rows: 24, cols: 300 };

    /// What a program gets that has written `before`.
    fn after(before: &str, typed: &Typed) -> String {
        let mut filter = Filter::default();
        filter.push(before.as_bytes(), &mut Vec::new());
        let bytes = encode(typed, &filter.modes, SIZE);
        bytes.escape_ascii().to_string()
    }

    /// `C-`, `M-` and `S-` stand for Ctrl, Alt and Shift.
    fn press(before: &str, name: &str) -> String {
        let (mut key, mut with) = (name, Modifiers::default());
        while let Some((start @ ("C" | "M" | "S"), rest)) = key.split_once('-').filter(|(_, rest)| !rest.is_empty()) {
            match start {
                "C" => with.ctrl = true,
                "M" => with.alt = true,
                _ => with.shift = true,
            }
            key = rest;
        }
        let key = key.to_owned();
        after(before, &Typed::Key(Pressed { key, with }))
    }

    #[test]
    fn keys_are_what_a_terminal_sends() {
        for (name, plain, flags, all) in [
            ("Enter", "\r", "\r", "\x1b[13u"),
            ("S-Enter", "\r", "\x1b[13;2u", "\x1b[13;2u"),
            ("M-Enter", "\x1b\r", "\x1b[13;3u", "\x1b[13;3u"),
            ("Tab", "\t", "\t", "\x1b[9u"),
            ("S-Tab", "\x1b[Z", "\x1b[9;2u", "\x1b[9;2u"),
            ("Backspace", "\x7f", "\x7f", "\x1b[127u"),
            ("C-Backspace", "\x08", "\x1b[127;5u", "\x1b[127;5u"),
            ("Escape", "\x1b", "\x1b[27u", "\x1b[27u"),
            ("C-c", "\x03", "\x1b[99;5u", "\x1b[99;5u"),
            ("C-S-C", "\x03", "\x1b[99;6u", "\x1b[99;6u"),
            ("C- ", "\0", "\x1b[32;5u", "\x1b[32;5u"),
            ("C--", "\x1f", "\x1b[45;5u", "\x1b[45;5u"),
            ("M-b", "\x1bb", "\x1b[98;3u", "\x1b[98;3u"),
            ("C-M-a", "\x1b\x01", "\x1b[97;7u", "\x1b[97;7u"),
            ("ArrowUp", "\x1b[A", "\x1b[A", "\x1b[A"),
            ("C-ArrowLeft", "\x1b[1;5D", "\x1b[1;5D", "\x1b[1;5D"),
            ("Home", "\x1b[H", "\x1b[H", "\x1b[H"),
            ("Delete", "\x1b[3~", "\x1b[3~", "\x1b[3~"),
            ("S-PageUp", "\x1b[5;2~", "\x1b[5;2~", "\x1b[5;2~"),
            ("F1", "\x1bOP", "\x1b[P", "\x1b[P"),
            ("F3", "\x1bOR", "\x1b[13~", "\x1b[13~"),
            ("F5", "\x1b[15~", "\x1b[15~", "\x1b[15~"),
            ("Shift", "", "", ""),
            ("AudioVolumeUp", "", "", ""),
            ("\x1b", "", "", ""),
        ] {
            for (before, want) in [("", plain), ("\x1b[>1u", flags), ("\x1b[=9u", all)] {
                let want = want.as_bytes().escape_ascii().to_string();
                assert_eq!(press(before, name), want, "{name} after {before:?}");
            }
        }
        for (before, name, want) in [
            ("\x1b[?1h", "ArrowUp", r"\x1bOA"),
            ("\x1b[?1h", "S-ArrowUp", r"\x1b[1;2A"),
            ("\x1b[?1h\x1b[>1u", "ArrowUp", r"\x1b[A"),
            ("\x1b[>4;2m", "S-Enter", r"\x1b[27;2;13~"),
            ("\x1b[>4;2m", "C-c", r"\x1b[27;5;99~"),
            ("\x1b[>4;1m", "C-c", r"\x03"),
            ("\x1b[>4;2m", "S-Tab", r"\x1b[Z"),
        ] {
            assert_eq!(press(before, name), want, "{name} after {before:?}");
        }
        assert_eq!(press("", &"x".repeat(100)), "");
    }

    #[test]
    fn text_is_text() {
        let text = Typed::Text("aB\u{e9}\n\u{1b}[A\u{9b}".to_owned());
        assert_eq!(after("", &text), r"aB\xc3\xa9\r[A");
        assert_eq!(after("\x1b[=8u", &Typed::Text("aB".to_owned())), r"\x1b[97u\x1b[98;2u");
        // The end of what is pasted cannot be in it, and nothing in it is a key.
        let paste = Typed::Paste("a\r\nb\nc\t\u{1b}[201~\u{3}d".to_owned());
        assert_eq!(after("", &paste), r"a\rb\rc\t[201~d");
        assert_eq!(after("\x1b[?2004h", &paste), r"\x1b[200~a\rb\rc\t[201~d\x1b[201~");
        assert_eq!(after("", &Typed::Focus(true)), "");
        assert_eq!(after("\x1b[?1004h", &Typed::Focus(true)), r"\x1b[I");
        assert_eq!(after("\x1b[?1004h", &Typed::Focus(false)), r"\x1b[O");
    }

    #[test]
    fn the_mouse_is_reported_as_the_program_wants() {
        let event = |action, button| {
            Typed::Mouse(Mouse {
                action,
                button,
                row: 4,
                col: 9,
                with: Modifiers::default(),
            })
        };
        let (down, up) = (event(Action::Down, Some(0)), event(Action::Up, Some(0)));
        let (drag, hover) = (event(Action::Move, Some(0)), event(Action::Move, None));
        let wheel = event(Action::Wheel(-2), None);
        for (before, want) in [
            ("", ["", "", "", "", ""]),
            ("\x1b[?1049h", ["", "", "", "", r"\x1b[A\x1b[A"]),
            ("\x1b[?1049h\x1b[?1h", ["", "", "", "", r"\x1bOA\x1bOA"]),
            ("\x1b[?9h", [r"\x1b[M *%", "", "", "", ""]),
            (
                "\x1b[?1000h",
                [r"\x1b[M *%", r"\x1b[M#*%", "", "", r"\x1b[M`*%\x1b[M`*%"],
            ),
            (
                "\x1b[?1000;1006h",
                [
                    r"\x1b[<0;10;5M",
                    r"\x1b[<0;10;5m",
                    "",
                    "",
                    r"\x1b[<64;10;5M\x1b[<64;10;5M",
                ],
            ),
            (
                "\x1b[?1003;1006h",
                [
                    r"\x1b[<0;10;5M",
                    r"\x1b[<0;10;5m",
                    r"\x1b[<32;10;5M",
                    r"\x1b[<35;10;5M",
                    r"\x1b[<64;10;5M\x1b[<64;10;5M",
                ],
            ),
        ] {
            let got = [&down, &up, &drag, &hover, &wheel].map(|event| after(before, event));
            assert_eq!(got, want, "after {before:?}");
        }
        // Outside of the screen there is nothing, and the oldest way has room for only so much.
        let far = Typed::Mouse(Mouse {
            action: Action::Down,
            button: Some(255),
            row: u16::MAX,
            col: u16::MAX,
            with: Modifiers {
                ctrl: true,
                ..Modifiers::default()
            },
        });
        assert_eq!(after("\x1b[?1000;1006h", &far), r"\x1b[<18;300;24M");
        assert_eq!(after("\x1b[?1000h", &far), "");
        let far = event(Action::Wheel(i16::MIN), None);
        assert_eq!(
            after("\x1b[?1049h", &far).len(),
            usize::from(MAX_WHEEL) * r"\x1b[A".len()
        );
    }

    #[test]
    fn a_page_says_it_in_json() {
        for (json, want) in [
            (r#"{"text":"a"}"#, Typed::Text("a".to_owned())),
            (
                r#"{"key":{"key":"c","ctrl":true}}"#,
                Typed::Key(Pressed {
                    key: "c".to_owned(),
                    with: Modifiers {
                        ctrl: true,
                        ..Modifiers::default()
                    },
                }),
            ),
            (
                r#"{"mouse":{"action":{"wheel":-3},"row":1,"col":2,"shift":true}}"#,
                Typed::Mouse(Mouse {
                    action: Action::Wheel(-3),
                    button: None,
                    row: 1,
                    col: 2,
                    with: Modifiers {
                        shift: true,
                        ..Modifiers::default()
                    },
                }),
            ),
            (r#"{"focus":true}"#, Typed::Focus(true)),
        ] {
            assert_eq!(serde_json::from_str::<Typed>(json).expect(json), want);
        }
    }
}
