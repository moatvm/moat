//! What `moat-init` does as PID 1 in the microVM: set up the guest, then run what the host asks for over vsock.
//!
//! `docs/init.md` has the design. Everything that needs a Linux kernel is behind `cfg(target_os = "linux")`; the
//! parsing works, and is tested, everywhere.

pub mod params;
pub mod resolve;

#[cfg(target_os = "linux")]
pub mod boot;
#[cfg(target_os = "linux")]
mod clock;
#[cfg(target_os = "linux")]
mod exec;
#[cfg(target_os = "linux")]
mod files;
#[cfg(target_os = "linux")]
mod net;
#[cfg(target_os = "linux")]
pub mod processes;
pub mod seal;
#[cfg(target_os = "linux")]
pub mod serve;
#[cfg(target_os = "linux")]
mod sys;

/// Writes a line to the console. Unlike `eprintln!` it does not panic when that fails: PID 1 must not.
#[cfg(target_os = "linux")]
macro_rules! log {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "moat-init: {}", format_args!($($arg)*));
    }};
}
#[cfg(target_os = "linux")]
pub(crate) use log;
