//! A session: an agent in a microVM, with the policy proxy and the resolver as its whole network, a clone of the user's
//! repository as its workspace, and a branch as its result.
//!
//! [`Session::start`] does everything up to the point where the agent could start, [`Session::run`] runs it, and
//! [`Session::finish`] ends the VM and takes over what is new. Dropping a session ends it without a result. The design
//! is in `docs/run.md`.

pub mod agent;
pub mod agreed;
pub mod client;
mod fence;
mod filter;
mod keys;
mod label;
pub mod logs;
mod menu;
mod modes;
mod outbox;
pub mod output;
#[cfg(test)]
#[cfg(target_os = "linux")]
mod pty;
mod pulse;
pub mod remote;
mod screen;
mod secret;
mod server;
mod session;
pub mod setup;
pub mod sign_ins;
mod signals;
mod state;
pub mod tell;
mod terminal;
mod timezone;
mod typing;
pub mod units;
mod user;
mod view;
mod vm;
mod wire;
mod workspace;

use std::fmt;
use std::io;
use std::path::Path;

pub use agent::Agent;
pub use filter::Filter;
pub use keys::{Arrows, Key};
pub use label::{Label, Names};
pub use moatvm_proto::printable;
pub use moatvm_vm::{NETWORK_PROCESS, network_process};
pub use server::Server;
pub use session::{BASE_IMAGE, Machine, Outcome, Progress, Session, Spec};
pub use terminal::{RawMode, interactive};
pub use user::{User, dir_from_env, hide_memory};
pub use view::Viewed;
pub use wire::{Info, State, Usage};
pub use workspace::{GUEST_DIR, Imported, Repository};

/// The result of everything in this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// The images that sessions have converted so far, in the directory [`Machine::state`]. It fails if somebody else could
/// have put some there.
pub fn images(state: &Path) -> Result<moatvm_rootfs::Images> {
    state::images(state).map(moatvm_rootfs::Images::new)
}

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
    /// Another session, which this process does not run.
    Session(String),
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
            Self::Invalid(what) | Self::Workspace(what) | Self::Guest(what) | Self::Session(what) => f.write_str(what),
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
            Self::Invalid(_) | Self::Workspace(_) | Self::Guest(_) | Self::Session(_) => None,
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
