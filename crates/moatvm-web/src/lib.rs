//! The running sessions of the user in a browser on the same machine. This is the program behind `moat web`; nothing else
//! of Moat needs it.
//!
//! It is a client of the sessions, as `moat attach` is. It listens only at `127.0.0.1` and lets in only who has a key
//! ([`Access`]). What the agent draws ends in this process: the page gets text in cells and never puts it anywhere as
//! HTML. The design is in `docs/web.md`.

mod access;
mod connections;
mod page;
mod server;
mod sessions;
mod views;

pub use access::Access;
pub use server::{Web, serve};
