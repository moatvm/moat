//! The part of Moat that needs root: makes one microVM for whoever is at the other end of a socket.
//!
//! `serve` is the privileged side, which the program `moat-vmd` runs, and [`client`] the side of the session. They
//! exchange numbers and open files, nothing else. The design is in `docs/vmd.md`.

#[cfg(target_os = "linux")]
#[path = "client_linux.rs"]
pub mod client;
#[cfg(not(target_os = "linux"))]
#[path = "client_other.rs"]
pub mod client;
#[cfg(target_os = "linux")]
mod server;
#[cfg(target_os = "linux")]
mod wire;

pub use moatvm_vm::Forgotten;
#[cfg(target_os = "linux")]
pub use server::{Config, serve};

/// Where systemd listens for `moat-vmd`.
pub const SOCKET: &str = "/run/moat-vmd.sock";
/// The most VMs that one user has at the same time.
pub const MAX_VMS: usize = 8;
/// The most virtual CPUs of a VM.
pub const MAX_VCPUS: u8 = 8;
/// The most memory of a VM in MiB.
pub const MAX_MEMORY_MIB: u32 = 16 << 10;
/// The largest disk of a VM in bytes.
pub const MAX_DISK: u64 = 80 << 30;
