//! What a program has switched on in the terminal, besides what is on the screen: how keys and the mouse are reported,
//! the shape of the cursor, the title. A terminal that comes later has to be brought into the same state.

/// The most entries of a stack of keyboard flags. Terminals have such a limit too.
const MAX_KEYBOARD: usize = 16;

/// The state [`crate::Filter`] has let through so far. The emulator of the screen knows the other modes: origin,
/// wrapping, inserting, the visible cursor and which screen is shown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Modes {
    /// Whether the alternate screen is shown.
    pub alternate: bool,
    /// The private modes that are set, in the order in which that happened: of the ways to report the mouse, the last
    /// one counts.
    set: Vec<u16>,
    /// Whether the keypad sends sequences of its own.
    keypad: bool,
    /// The keyboard flags of the main screen and of the alternate screen.
    keyboard: [Keyboard; 2],
    /// How keys with modifiers are sent (xterm's `modifyOtherKeys`).
    other_keys: u16,
    cursor: u16,
    pub title: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Keyboard {
    flags: u16,
    /// What `CSI < u` goes back to.
    stack: Vec<u16>,
}

/// The modes that are kept here.
const KEPT: [u16; 14] = [1, 5, 9, 66, 1000, 1002, 1003, 1004, 1005, 1006, 1015, 1016, 2004, 2031];

impl Modes {
    /// Takes note of a control sequence, `CSI parameters last`.
    pub fn control(&mut self, parameters: &[u8], last: u8) {
        let (mark, rest) = match parameters {
            [mark @ (b'?' | b'>' | b'<' | b'='), rest @ ..] => (*mark, rest),
            _ => (0, parameters),
        };
        let mut numbers = rest.split(|&b| b == b';').map(number);
        let first = numbers.next().flatten();
        let second = numbers.next().flatten();
        match (mark, last) {
            (b'?', b'h' | b'l') => {
                for mode in rest.split(|&b| b == b';').filter_map(number) {
                    self.mode(mode, last == b'h');
                }
            }
            (b'>', b'u') => {
                let keyboard = self.keyboard();
                if keyboard.stack.len() == MAX_KEYBOARD {
                    keyboard.stack.remove(0);
                }
                keyboard.stack.push(keyboard.flags);
                keyboard.flags = first.unwrap_or(0);
            }
            (b'<', b'u') => {
                let keyboard = self.keyboard();
                for _ in 0..first.unwrap_or(1).max(1) {
                    match keyboard.stack.pop() {
                        Some(flags) => keyboard.flags = flags,
                        None => {
                            keyboard.flags = 0;
                            break;
                        }
                    }
                }
            }
            (b'=', b'u') => {
                let (keyboard, flags) = (self.keyboard(), first.unwrap_or(0));
                match second.unwrap_or(1) {
                    1 => keyboard.flags = flags,
                    2 => keyboard.flags |= flags,
                    3 => keyboard.flags &= !flags,
                    _ => {}
                }
            }
            (b'>', b'm') if first == Some(4) => self.other_keys = second.unwrap_or(0),
            (b'>', b'n') if first == Some(4) => self.other_keys = 0,
            // The shape of the cursor. The space belongs to the end of the sequence.
            (0, b'q') => self.cursor = rest.strip_suffix(b" ").and_then(number).unwrap_or(0),
            // A soft reset.
            (0, b'p') if rest == b"!" => {
                self.mode(1, false);
                self.keypad = false;
            }
            _ => {}
        }
    }

    /// Takes note of `ESC last`.
    pub fn escape(&mut self, last: u8) {
        match last {
            b'=' => self.keypad = true,
            b'>' => self.keypad = false,
            b'c' => *self = Self::default(),
            _ => {}
        }
    }

    pub fn set_title(&mut self, title: &str) {
        title.clone_into(&mut self.title);
    }

    /// Brings a terminal that has been reset into this state, except for the keyboard flags.
    pub fn restore(&self, out: &mut Vec<u8>) {
        let mut write = |text: String| out.extend_from_slice(text.as_bytes());
        for mode in &self.set {
            write(format!("\x1b[?{mode}h"));
        }
        if self.keypad {
            write("\x1b=".to_owned());
        }
        if self.other_keys != 0 {
            write(format!("\x1b[>4;{}m", self.other_keys));
        }
        if self.cursor != 0 {
            write(format!("\x1b[{} q", self.cursor));
        }
        if !self.title.is_empty() {
            write(format!("\x1b]2;{}\x07", self.title));
        }
    }

    /// Sets the keyboard flags of the main or the alternate screen, which has to be shown at that moment.
    pub fn restore_keyboard(&self, alternate: bool, out: &mut Vec<u8>) {
        let Keyboard { flags, stack } = &self.keyboard[usize::from(alternate)];
        if stack.is_empty() {
            if *flags != 0 {
                out.extend_from_slice(format!("\x1b[={flags}u").as_bytes());
            }
            return;
        }
        // The first entry is what the terminal started with.
        for flags in stack.iter().skip(1).chain([flags]) {
            out.extend_from_slice(format!("\x1b[>{flags}u").as_bytes());
        }
    }

    /// Whether this private mode is set.
    pub fn is_set(&self, mode: u16) -> bool {
        self.set.contains(&mode)
    }

    /// How the mouse is reported: the mode that was set last.
    pub fn mouse(&self) -> Option<u16> {
        self.set
            .iter()
            .rfind(|mode| [9, 1000, 1002, 1003].contains(mode))
            .copied()
    }

    pub fn keyboard_flags(&self) -> u16 {
        self.keyboard[usize::from(self.alternate)].flags
    }

    pub fn other_keys(&self) -> u16 {
        self.other_keys
    }

    pub fn cursor(&self) -> u16 {
        self.cursor
    }

    fn keyboard(&mut self) -> &mut Keyboard {
        &mut self.keyboard[usize::from(self.alternate)]
    }

    fn mode(&mut self, mode: u16, on: bool) {
        match mode {
            // The filter knows no other name for it.
            1049 => self.alternate = on,
            _ if KEPT.contains(&mode) => {
                self.set.retain(|&other| other != mode);
                if on {
                    self.set.push(mode);
                }
            }
            _ => {}
        }
    }
}

fn number(digits: &[u8]) -> Option<u16> {
    std::str::from_utf8(digits).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use crate::Filter;

    /// What a new terminal gets after `input`.
    fn restored(input: &str) -> String {
        let (mut filter, mut out) = (Filter::default(), Vec::new());
        filter.push(input.as_bytes(), &mut out);
        out.clear();
        filter.modes.restore(&mut out);
        filter.modes.restore_keyboard(filter.modes.alternate, &mut out);
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn a_new_terminal_is_brought_into_the_same_state() {
        for (input, want) in [
            ("text\x1b[31m", ""),
            (
                "\x1b[?1000h\x1b[?1003;1006h\x1b[?2004h\x1b[?1006l",
                "\x1b[?1000h\x1b[?1003h\x1b[?2004h",
            ),
            // The one that was set last counts.
            ("\x1b[?1003h\x1b[?1000h\x1b[?1003h", "\x1b[?1000h\x1b[?1003h"),
            ("\x1b=\x1b[?1h\x1b[!p", ""),
            ("\x1b=\x1b[>4;2m\x1b[5 q", "\x1b=\x1b[>4;2m\x1b[5 q"),
            ("\x1b[>4;2m\x1b[>4m\x1b[5 q\x1b[ q", ""),
            ("\x1b]0;a title\x07", "\x1b]2;a title\x07"),
            // The keyboard: each screen has its own flags.
            ("\x1b[>1u", "\x1b[>1u"),
            ("\x1b[=1u\x1b[=4;2u", "\x1b[=5u"),
            ("\x1b[>1u\x1b[>5u", "\x1b[>1u\x1b[>5u"),
            ("\x1b[>1u\x1b[>5u\x1b[<u", "\x1b[>1u"),
            ("\x1b[>1u\x1b[>5u\x1b[<9u", ""),
            ("\x1b[>1u\x1b[?1049h", ""),
            ("\x1b[>1u\x1b[?1049h\x1b[>3u\x1b[?1049l", "\x1b[>1u"),
            // Shown by the emulator, or only for a moment.
            ("\x1b[?25l\x1b[?6h\x1b[?7l\x1b[?2026h\x1b[?1048h", ""),
            ("\x1b[?1000h\x1b[>1u\x1b=\x1b[5 q\x1b]2;x\x07\x1bc", ""),
        ] {
            assert_eq!(restored(input), want, "{input:?}");
        }
    }

    #[test]
    fn what_is_kept_is_bounded() {
        assert!(restored(&"\x1b[>65535u".repeat(1000)).len() < 500);
        assert!(restored(&"\x1b[?1000h".repeat(1000)).len() < 100);
        assert!(restored(&format!("\x1b]2;{}\x07", "x".repeat(10_000))).len() < 500);
        assert_eq!(restored("\x1b[<65535u\x1b[=99999999;2u\x1b[>4;99999999m"), "");
    }
}
