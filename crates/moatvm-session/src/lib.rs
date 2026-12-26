//! A session: an agent in a microVM, with the policy proxy and the resolver as its whole network, a clone of the user's
//! repository as its workspace, and a branch as its result.
//!
//! [`Session::start`] does everything up to the point where the agent could start, [`Session::run`] runs it, and
//! [`Session::finish`] ends the VM and takes over what is new. Dropping a session ends it without a result. The design
//! is in `docs/run.md`.

pub mod agent;
mod filter;
mod session;
mod signals;
mod state;
mod terminal;
mod user;
mod workspace;

use std::fmt;
use std::io;

pub use agent::Agent;
pub use filter::Filter;
pub use session::{Machine, Outcome, Session, Spec};
pub use terminal::interactive;
pub use user::User;
pub use workspace::{GUEST_DIR, Imported, Repository};

/// The result of everything in this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a session failed. The text is safe to show in a terminal, although parts of it can come from the guest.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A file, a program or the terminal of this machine.
    Io {
        what: String,
        source: io::Error,
    },
    /// The policy, the agent or a credential cannot be used as it is.
    Invalid(String),
    /// The repository, or passing it back and forth.
    Workspace(String),
    /// The guest did not do what it should.
    Guest(String),
    Image(moatvm_rootfs::Error),
    Vm(moatvm_vm::Error),
    Proxy(moatvm_proxy::Error),
}

impl Error {
    fn io(what: &str, source: io::Error) -> Self {
        Self::Io {
            what: what.to_owned(),
            source,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { what, source } => write!(f, "{what}: {source}"),
            Self::Invalid(what) | Self::Workspace(what) | Self::Guest(what) => f.write_str(what),
            Self::Image(err) => err.fmt(f),
            Self::Vm(err) => err.fmt(f),
            Self::Proxy(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Invalid(_) | Self::Workspace(_) | Self::Guest(_) => None,
            Self::Image(err) => Some(err),
            Self::Vm(err) => Some(err),
            Self::Proxy(err) => Some(err),
        }
    }
}

impl From<moatvm_rootfs::Error> for Error {
    fn from(err: moatvm_rootfs::Error) -> Self {
        Self::Image(err)
    }
}

impl From<moatvm_vm::Error> for Error {
    fn from(err: moatvm_vm::Error) -> Self {
        Self::Vm(err)
    }
}

impl From<moatvm_proxy::Error> for Error {
    fn from(err: moatvm_proxy::Error) -> Self {
        Self::Proxy(err)
    }
}
