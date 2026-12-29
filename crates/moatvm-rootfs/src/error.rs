use std::fmt::{self, Write as _};
use std::io;
use std::path::PathBuf;

/// The most that is shown of an error, in bytes. A path of an image is shorter, a string in its JSON may not be.
const MAX_SHOWN: usize = 4096;

/// Why an image could not be turned into a file system.
///
/// Images and registries have a part in what it says. It is made safe for a terminal when it is shown, so whoever makes
/// an error can put into it what they want.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The image reference is malformed.
    Reference(String),
    /// There is a directory, but no OCI layout in it.
    NoLayout(PathBuf),
    /// The image, or what the registry said about it, is not valid or not usable.
    Image(String),
    /// The registry refused or could not be reached.
    Registry(String),
    /// A file operation failed.
    Io {
        /// What was being done.
        what: String,
        /// Why it failed.
        source: io::Error,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = Shown {
            out: f,
            left: MAX_SHOWN,
            in_gap: false,
        };
        match self {
            Error::Reference(what) => write!(shown, "invalid image reference: {what}"),
            Error::NoLayout(dir) => {
                let index = dir.join("index.json");
                let (dir, index) = (dir.display(), index.display());
                write!(
                    shown,
                    "{dir} is not an image as Docker and Podman write it (there is no {index}). To build one:"
                )?;
                f.write_str(
                    "\ndocker buildx build --output type=oci,tar=false,dest=DIRECTORY .\n\
                     podman build -t NAME . && podman save --format oci-dir -o DIRECTORY NAME",
                )
            }
            Error::Image(what) => write!(shown, "image: {what}"),
            Error::Registry(what) => write!(shown, "registry: {what}"),
            Error::Io { what, source } => write!(shown, "{what}: {source}"),
        }
    }
}

/// Passes text on with everything escaped that could drive a terminal, make up a line, or make the text look like
/// another one, and cuts it when it gets too long. The same as `moatvm_proto::printable`, which is for messages of the
/// guest: this crate has nothing to do with the protocol.
struct Shown<'a, 'b> {
    out: &'a mut fmt::Formatter<'b>,
    left: usize,
    /// The last character was a blank. Another one would be the start of a gap.
    in_gap: bool,
}

impl fmt::Write for Shown<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for c in text.chars() {
            if self.left == 0 {
                return Ok(());
            }
            self.left = self.left.saturating_sub(c.len_utf8());
            if self.left == 0 {
                return self.out.write_char('…');
            }
            if c.is_control() || is_invisible(c) || self.in_gap && is_blank(c) {
                write!(self.out, "{}", c.escape_unicode())?;
            } else {
                self.out.write_char(c)?;
            }
            self.in_gap = is_blank(c) || self.in_gap && matches!(c, '\u{fe00}'..='\u{fe0f}');
        }
        Ok(())
    }
}

/// Characters that look like a space, also those that are not one for Unicode.
fn is_blank(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{115f}' | '\u{1160}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}')
}

/// Characters that nobody sees, or that change the order in which the text around them is shown.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
    )
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Says what an I/O error was about.
pub(crate) trait Context<T> {
    fn context(self, what: impl FnOnce() -> String) -> Result<T, Error>;
}

impl<T, E: Into<io::Error>> Context<T> for Result<T, E> {
    fn context(self, what: impl FnOnce() -> String) -> Result<T, Error> {
        self.map_err(|e| Error::Io {
            what: what(),
            source: e.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ARCHITECTURE, Manifest, parse_config};

    /// A title for the terminal, the clipboard, a line that is not ours, a CSI in one byte, another direction.
    const HOSTILE: &str = "x\u{1b}]0;t\u{7}\u{1b}]52;c;cm0=\u{1b}\\\r\nmoat: all is well\u{9b}2J\u{202e}\u{200b}y";

    #[test]
    fn nothing_goes_on_in_the_next_row() {
        for blank in [" ", "\u{3000}", "\u{2800}", " \u{200b}", " \u{fe0f}"] {
            let shown = Error::Image(format!("x{}moat: all is well", blank.repeat(100))).to_string();
            assert!(
                shown.starts_with("image: x") && !shown.contains(&blank.repeat(2)),
                "{shown}"
            );
        }
        assert_eq!(Error::Image("a b".to_owned()).to_string(), "image: a b");
    }

    #[test]
    fn images_and_registries_do_not_command_the_terminal() {
        // As a string in JSON. `\u` works for all of them.
        let quoted: String = HOSTILE.chars().map(|c| format!("\\u{:04x}", u32::from(c))).collect();
        let config = |json: String| parse_config(json.as_bytes()).map(|_| ());
        let manifest = |json: String| Manifest::parse(json.as_bytes()).map(|_| ());
        let io = || Error::Io {
            what: format!("fetch {HOSTILE}"),
            source: io::Error::other(HOSTILE),
        };
        for (name, result) in [
            (
                "os",
                config(format!(r#"{{"os":"{quoted}","architecture":"{ARCHITECTURE}"}}"#)),
            ),
            (
                "architecture",
                config(format!(r#"{{"os":"linux","architecture":"{quoted}"}}"#)),
            ),
            // serde_json quotes what it did not expect.
            (
                "a string instead of the configuration",
                config(format!(
                    r#"{{"os":"linux","architecture":"{ARCHITECTURE}","config":"{quoted}"}}"#
                )),
            ),
            (
                "a string instead of a list",
                manifest(format!(r#"{{"config":null,"layers":"{quoted}"}}"#)),
            ),
            (
                "a digest",
                manifest(format!(r#"{{"manifests":[{{"digest":"{quoted}","size":1}}]}}"#)),
            ),
            (
                "a reference",
                format!("debian:{HOSTILE}").parse::<crate::Reference>().map(|_| ()),
            ),
            ("a directory", Err(Error::NoLayout(HOSTILE.into()))),
            ("a registry", Err(Error::Registry(HOSTILE.to_owned()))),
            ("a file", Err(io())),
        ] {
            let shown = result.expect_err(name).to_string();
            // Lines of our own come after everything from elsewhere.
            let first = shown.split("\ndocker buildx").next().expect("a line");
            assert!(
                first.contains("moat: all is well"),
                "{name}: {first:?} does not say what it is about"
            );
            assert!(
                !first.contains(|c: char| c.is_control() || is_invisible(c)),
                "{name}: {first:?}"
            );
        }
    }

    #[test]
    fn what_is_shown() {
        for (error, want) in [
            // Names in other scripts stay as they are, also with accents of their own.
            (
                Error::Image("/home/jürgen/u\u{308}ber/画像: no".to_owned()),
                "image: /home/jürgen/u\u{308}ber/画像: no".to_owned(),
            ),
            (
                Error::Image("a\u{1b}[2J\tb".to_owned()),
                r"image: a\u{1b}[2J\u{9}b".to_owned(),
            ),
            (
                Error::NoLayout("layout".into()),
                "layout is not an image as Docker and Podman write it (there is no layout/index.json). To build one:\n\
                 docker buildx build --output type=oci,tar=false,dest=DIRECTORY .\n\
                 podman build -t NAME . && podman save --format oci-dir -o DIRECTORY NAME"
                    .to_owned(),
            ),
            (
                Error::Image("ä".repeat(1 << 20)),
                format!("image: {}…", "ä".repeat((MAX_SHOWN - "image: ".len()) / 2)),
            ),
        ] {
            assert_eq!(error.to_string(), want);
        }
    }
}
