//! What every part needs of the file system.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

/// Removes a file, or a directory with everything in it, if it is there.
pub(crate) fn remove(path: &Path) {
    if fs::remove_dir_all(path).is_err() {
        let _ = fs::remove_file(path);
    }
}

/// Bytes that nobody can guess.
pub(crate) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}
