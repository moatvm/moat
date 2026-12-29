//! The names in `outputs/` in the state directory. What the files are is in [`crate::output`].

use std::fs::{self, File, TryLockError};
use std::io;
use std::path::Path;

use crate::files;
use crate::state::label::is_name;

/// The name of the session that an output is from.
pub(crate) fn session_of(name: &str) -> Option<&str> {
    let (session, number) = match name.split_once('-') {
        Some((session, number)) => (session, Some(number)),
        None => (name, None),
    };
    let is_number = |number: &str| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    (is_name(session) && number.is_none_or(is_number)).then_some(session)
}

/// Whether there is an output of a session with this name, also an unfinished one.
pub(crate) fn is_taken(dirs: &Path, session: &str) -> io::Result<bool> {
    for entry in fs::read_dir(dirs)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if session_of(name.strip_prefix('.').unwrap_or(&name)) == Some(session) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Removes what was never finished, because the process has died. `is_dead` says so of a session. A `moat get` can go on
/// after its session, so it has a lock of its own.
pub(crate) fn sweep(dirs: &Path, is_dead: impl Fn(&str) -> bool) -> io::Result<()> {
    for entry in fs::read_dir(dirs)? {
        let entry = entry?;
        let name = entry.file_name();
        let session = name.to_str().and_then(|name| session_of(name.strip_prefix('.')?));
        let is_locked = || {
            let lock = File::open(entry.path()).map(|dir| dir.try_lock());
            matches!(lock, Ok(Err(TryLockError::WouldBlock)))
        };
        if session.is_some_and(&is_dead) && !is_locked() {
            files::remove(&entry.path());
        }
    }
    Ok(())
}
