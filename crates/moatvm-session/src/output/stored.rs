//! What sessions have brought and nobody has removed yet, in `outputs/` in the state directory.

use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::state::outputs::session_of;
use crate::{Error, Result, state};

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

/// All of them, the newest first.
pub fn all(state: &Path) -> Vec<Stored> {
    let now = SystemTime::now();
    let mut all: Vec<_> = state::files(state, &state::outputs_in(state))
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
