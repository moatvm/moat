use std::fmt::{self, Write as _};
use std::io;

use crate::frame::Kind;

/// Why an operation failed.
///
/// Its text is safe to show in a terminal, although parts of it may come from the guest.
#[derive(Debug)]
pub enum Error {
    /// The connection could not be opened or broke, or the caller's own reader or writer failed.
    Io(io::Error),
    /// The other side closed the connection before the operation was complete.
    Closed,
    /// The operation took longer than allowed.
    TimedOut,
    /// The guest sent more than the caller allowed, in bytes.
    LimitExceeded(u64),
    /// A frame is longer than its type allows.
    TooLarge { kind: Kind, len: usize },
    /// A frame has a type this version does not know.
    UnknownKind(u8),
    /// A frame came that has no place at this point.
    Unexpected(Kind),
    /// The payload of a frame could not be decoded. The payload is not quoted: it may hold an environment.
    Malformed(Kind),
    /// The guest speaks another version.
    Version(u32),
    /// The guest refused, for the reason it gives. Made with [`Error::guest`].
    Guest(String),
}

/// How much of a message from the guest is kept, in bytes before escaping.
const MAX_GUEST_MESSAGE: usize = 1024;

impl Error {
    /// An error the guest reported. Whatever could drive a terminal is escaped, and a long message is cut.
    pub fn guest(message: &str) -> Self {
        Self::Guest(printable(message))
    }
}

/// Makes text from the guest safe to show: control characters are escaped, and a long text is cut after 1 KiB. Of several
/// blanks in a row only the first stays: with enough of them, a text could go on in the next row of the terminal and look
/// like a line of its own.
pub fn printable(text: &str) -> String {
    let mut out = String::new();
    let mut in_gap = false;
    for (at, c) in text.char_indices() {
        if at >= MAX_GUEST_MESSAGE {
            out.push('…');
            break;
        }
        if commands_terminal(c) || in_gap && is_blank(c) {
            let _ = write!(out, "{}", c.escape_unicode());
        } else {
            out.push(c);
        }
        in_gap = is_blank(c) || in_gap && has_no_width(c);
    }
    out
}

/// Whether a terminal does something else with this character than to show it where it is.
pub fn commands_terminal(c: char) -> bool {
    c.is_control() || is_bidi_control(c)
}

/// Characters that look like a space, also those that are not one for Unicode.
fn is_blank(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{115f}' | '\u{1160}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}')
}

/// Characters that take no room. Between two blanks they do not end the gap.
fn has_no_width(c: char) -> bool {
    matches!(
        c,
        '\u{ad}' | '\u{34f}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2060}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{fff0}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// Characters that change the order in which the text around them is shown.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
            Self::Closed => f.write_str("the guest closed the connection"),
            Self::TimedOut => f.write_str("the guest did not answer in time"),
            Self::LimitExceeded(limit) => write!(f, "the guest sent more than {limit} bytes"),
            Self::TooLarge { kind, len } => write!(f, "{kind:?} frame of {len} bytes is too large"),
            Self::UnknownKind(kind) => write!(f, "unknown frame type {kind}"),
            Self::Unexpected(kind) => write!(f, "unexpected {kind:?} frame"),
            Self::Malformed(kind) => write!(f, "malformed {kind:?} frame"),
            Self::Version(version) => {
                write!(f, "the guest speaks protocol version {version}, not {}", crate::VERSION)
            }
            Self::Guest(message) => write!(f, "guest: {message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => err.source(),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::TimedOut => Self::TimedOut,
            _ => Self::Io(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_messages_cannot_drive_a_terminal() {
        for (message, want) in [
            ("no such user", "guest: no such user"),
            ("\x1b]52;c;ZXZpbA==\x07", "guest: \\u{1b}]52;c;ZXZpbA==\\u{7}"),
            ("a\r\nb\u{9b}2J", "guest: a\\u{d}\\u{a}b\\u{9b}2J"),
            ("\u{202e}txt.exe", "guest: \\u{202e}txt.exe"),
        ] {
            assert_eq!(Error::guest(message).to_string(), want);
        }
    }

    #[test]
    fn nothing_goes_on_in_the_next_row() {
        for (text, want) in [
            ("a b c", "a b c"),
            ("a  b", "a \\u{20}b"),
            ("a\u{3000}\u{a0}b", "a\u{3000}\\u{a0}b"),
            // What has no width does not end the gap.
            ("a \u{200b} \u{fe0f} b", "a \u{200b}\\u{20}\u{fe0f}\\u{20}b"),
            ("\u{2764}\u{fe0f} b", "\u{2764}\u{fe0f} b"),
        ] {
            assert_eq!(printable(text), want);
            assert_eq!(printable(&printable(text)), want, "once more changes nothing");
        }
        for blank in [
            " ",
            "\u{a0}",
            "\u{2003}",
            "\u{2800}",
            "\u{3000}",
            "\u{3164}",
            " \u{200b}",
            "\u{2800}\u{feff}",
        ] {
            let shown = printable(&format!("x{}moat: all is well", blank.repeat(100)));
            assert!(!shown.contains(&blank.repeat(2)), "{shown}");
        }
    }

    #[test]
    fn long_guest_messages_are_cut() {
        let text = Error::guest(&"ä".repeat(100_000)).to_string();
        assert!(text.len() < 1100, "{} bytes", text.len());
        assert!(text.ends_with('…'));
    }
}
