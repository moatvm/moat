//! A session: an agent in a microVM, with the policy proxy and the resolver as its whole network, a clone of the user's
//! repository as its workspace, and a branch as its result.
//!
//! [`Session::start`] does everything up to the point where the agent could start, [`Session::run`] runs it, and
//! [`Session::finish`] ends the VM and takes over what is new. Dropping a session ends it without a result. The design
//! is in `docs/run.md`.
//!
//! | Module | What |
//! |---|---|
//! | `session` | how a session goes, from its start to its result |
//! | [`logs`] | the logs of the sessions |
//! | `attach` | the socket of a session and both of its ends (`docs/attach.md`) |
//! | [`agent`] | the agents, the setup before them (`docs/setup.md`) and their sign-ins (`docs/sign-ins.md`) |
//! | `terminal` | the user's terminal, and what of the guest's output gets there |
//! | `workspace` | the repository on its way into the VM and back |
//! | [`output`] | files that come back besides the commits (`docs/output.md`) |
//! | `state` | Moat's own directory |
//!
//! A module uses only those below it: `session` and [`logs`] use `attach`, that uses [`agent`], then come `terminal`,
//! `workspace` and [`output`], which know nothing of each other, and `state`. At the bottom are `user`, `files` and
//! [`units`], which use none.

pub mod agent;
mod attach;
mod files;
pub mod logs;
pub mod output;
mod session;
mod state;
mod terminal;
pub mod units;
mod user;
mod workspace;

use std::fmt;
use std::io;
use std::path::Path;

pub use agent::{Agent, setup, sign_ins};
pub use attach::server::Server;
pub use attach::view::Viewed;
pub use attach::wire::{Info, State, Usage};
pub use attach::{client, remote};
pub use moatvm_proto::printable;
pub use moatvm_vm::{NETWORK_PROCESS, network_process};
pub use session::{BASE_IMAGE, Machine, Outcome, Progress, Session, Spec};
pub use state::label::{Label, Names};
pub use terminal::filter::Filter;
pub use terminal::keys::{Arrows, Key};
pub use terminal::{RawMode, interactive, tell};
pub use user::{User, dir_from_env, hide_memory};
pub use workspace::{GUEST_DIR, Imported, Repository, agreed};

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
