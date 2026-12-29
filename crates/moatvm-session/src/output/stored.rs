//! What sessions have brought and nobody has removed yet, in `outputs/` in the state directory.

use std::fs::{self, File, Metadata, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::attach::client;
use crate::{Error, Result, state, workspace};

/// A directory of the outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    /// That of the session, and a number if it was still running.
    pub name: String,
    pub dir: PathBuf,
    pub files: u64,
    pub bytes: u64,
    pub age: Duration,
}

/// What [`prune`] has removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub outputs: usize,
    pub bytes: u64,
}

/// The name of the session that an output is from.
fn session_of(name: &str) -> Option<&str> {
    let (session, number) = match name.split_once('-') {
        Some((session, number)) => (session, Some(number)),
        None => (name, None),
    };
    let is_number = |number: &str| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    (state::is_name(session) && number.is_none_or(is_number)).then_some(session)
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
            workspace::remove(&entry.path());
        }
    }
    Ok(())
}

/// All of them, the newest first.
pub fn all(state: &Path) -> Vec<Stored> {
    let now = SystemTime::now();
    let mut all: Vec<_> = client::files(state, &state::outputs_in(state))
        .into_iter()
        .filter(|(name, _)| session_of(name).is_some())
        .filter_map(|(name, dir)| {
            let metadata = fs::symlink_metadata(&dir).ok().filter(Metadata::is_dir)?;
            let (files, bytes) = measure(&dir);
            // A time in the future is now.
            let age = metadata.modified().ok().and_then(|time| now.duration_since(time).ok());
            Some(Stored {
                name,
                dir,
                files,
                bytes,
                age: age.unwrap_or_default(),
            })
        })
        .collect();
    all.sort_by(|a, b| (a.age, &a.name).cmp(&(b.age, &b.name)));
    all
}

/// How many files there are, and their bytes. The user can have put links there, which count for nothing.
fn measure(dir: &Path) -> (u64, u64) {
    let (mut files, mut bytes) = (0, 0);
    let mut dirs = vec![dir.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            match entry.metadata() {
                Ok(metadata) if metadata.is_dir() => dirs.push(entry.path()),
                Ok(metadata) if metadata.is_file() => {
                    files += 1;
                    bytes += metadata.len();
                }
                _ => {}
            }
        }
    }
    (files, bytes)
}

/// Removes those that are older than this. Those of sessions that are running stay.
pub fn prune(state: &Path, older_than: Duration) -> Result<Pruned> {
    let dirs = state::outputs_in(state);
    if !dirs.exists() {
        return Ok(Pruned::default());
    }
    // In a directory of somebody else this fails.
    state::prepare(state)?;
    let failed = |e| Error::io(&format!("remove old outputs in {}", dirs.display()), e);
    let _all = state::lock_all(state).map_err(failed)?;
    let mut pruned = Pruned::default();
    for Stored {
        name, dir, bytes, age, ..
    } in all(state)
    {
        let is_running = session_of(&name).is_some_and(|session| state::is_alive(state, session));
        if age < older_than || is_running {
            continue;
        }
        // So that nobody takes the rest for a result. If this is interrupted, the next session removes it.
        let unfinished = dirs.join(format!(".{name}"));
        fs::rename(&dir, &unfinished).map_err(failed)?;
        fs::remove_dir_all(&unfinished).map_err(failed)?;
        pruned.outputs += 1;
        pruned.bytes += bytes;
    }
    Ok(pruned)
}
