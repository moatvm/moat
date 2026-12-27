//! `moat-web` against a session that is made up here: no VM, no agent, but the same messages on the same kind of socket.
//! `server` needs nothing else. `browser` needs Chromium: `make test-web`.

#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod browser;
mod chromium;
mod http;
mod server;
mod session;
