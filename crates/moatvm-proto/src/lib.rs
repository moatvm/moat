//! The protocol between the session process on the host and `moat-init`, PID 1 in the microVM.
//!
//! The host opens one vsock connection per operation, sends a [`Request`] and reads what the guest answers. The guest
//! never opens a connection. `docs/proto.md` has the design; [`host::Guest`] is the host's side of it.
//!
//! The guest is hostile. Everything the host reads here is bounded, and nothing it can send makes this crate panic.

mod error;
pub mod frame;
pub mod host;
mod message;
pub mod seal;
pub mod tunnel;

pub use error::{Error, commands_terminal, printable};
pub use message::{Exec, Exit, Reply, Request, WinSize};

/// The version of the protocol. Host and guest must have the same one.
pub const VERSION: u32 = 2;

/// How many bytes of a program's input may be under way before the guest allows more with a `Credit` frame.
pub const INPUT_WINDOW: u32 = 256 << 10;

/// The vsock port `moat-init` listens on in the guest.
pub const PORT: u32 = 1024;

/// Where `moat-init` looks for programs when the environment has no `PATH`, as container runtimes do.
pub const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
