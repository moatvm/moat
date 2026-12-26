//! What `disk_linux.rs` does, on systems where it does not work.

use std::io::{self, Write};
use std::path::Path;

use crate::{Error, Result};

const UNSUPPORTED: Error = Error::Unsupported("converting images works only on Linux so far");

pub fn check() -> Result<()> {
    Err(UNSUPPORTED)
}

pub fn make_ext4(
    _: &Path,
    _: &Path,
    _: u64,
    _: u64,
    _: &str,
    _: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    Err(UNSUPPORTED)
}

pub fn clone_file(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
