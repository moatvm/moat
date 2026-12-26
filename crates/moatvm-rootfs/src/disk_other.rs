//! What `disk_linux.rs` does, on systems where it does not work.

use std::io;
use std::path::{Path, PathBuf};

use crate::tree::Tree;
use crate::{Error, Result};

const UNSUPPORTED: Error = Error::Unsupported("converting images works only on Linux so far");

#[derive(Clone, Copy, Debug)]
pub enum Privileges {
    Root,
}

pub fn check(_: Privileges) -> Result<()> {
    Err(UNSUPPORTED)
}

pub fn extract(_: &Tree, _: &[PathBuf], _: &Path, _: Privileges) -> Result<()> {
    Err(UNSUPPORTED)
}

pub fn make_ext4(_: &Path, _: &Path, _: u64, _: u64, _: &str) -> Result<()> {
    Err(UNSUPPORTED)
}

pub fn clone_file(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
