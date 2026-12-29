//! Leaving a session and coming back: the socket of a session, and both of its ends. See `docs/attach.md`.

pub mod client;
pub(crate) mod find;
mod outbox;
pub mod remote;
pub(crate) mod server;
pub(crate) mod view;
pub(crate) mod wire;
