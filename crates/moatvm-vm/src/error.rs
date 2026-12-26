use std::fmt;
use std::io;

/// Why a VM could not be set up, started or controlled.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// This does not work on this system, or something it needs is missing.
    Unsupported(String),
    /// The caller asked for something that cannot be.
    Invalid(String),
    /// Something the VM needs could not be made or used.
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
            Error::Unsupported(what) | Error::Invalid(what) => f.write_str(what),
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
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the Linux backend does anything")
)]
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
