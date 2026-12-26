//! Turns OCI images into ext4 root file systems for microVMs.
//!
//! A [`Store`] takes an image from a registry or from an OCI layout on disk, flattens its layers, adds Moat's init
//! process and has `mke2fs` make a file system of the result, in a sparse file. None of that needs root. The file is
//! cached by the image's digest. VMs only read it: what a session writes goes to a disk of its own. See
//! `docs/rootfs.md`.
//!
//! The content of an image is not trusted on the host: nothing of it is run or mounted, sizes are bounded, and its
//! files never exist as files of the host.

mod archive;
mod digest;
mod error;
mod layer;
mod manifest;
mod pack;
mod reference;
mod source;
mod store;
mod tree;

#[cfg(target_os = "linux")]
#[path = "disk_linux.rs"]
mod disk;
#[cfg(not(target_os = "linux"))]
#[path = "disk_other.rs"]
mod disk;

pub use digest::Digest;
pub use error::Error;
pub use manifest::RunConfig;
pub use reference::Reference;
pub use store::{Image, Store, StoreConfig};

/// The result of everything in this crate.
pub type Result<T> = std::result::Result<T, Error>;
