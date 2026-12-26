use std::fmt;
use std::io;

/// Why an image could not be turned into a file system.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// This does not work on this system.
    Unsupported(&'static str),
    /// The image reference is malformed.
    Reference(String),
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
        match self {
            Error::Unsupported(what) => f.write_str(what),
            Error::Reference(what) => write!(f, "invalid image reference: {what}"),
            Error::Image(what) => write!(f, "image: {what}"),
            Error::Registry(what) => write!(f, "registry: {what}"),
            Error::Io { what, source } => write!(f, "{what}: {source}"),
        }
    }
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
