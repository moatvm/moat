//! Moat's directories on this machine.

use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::user::User;
use crate::{Error, Result, workspace};

/// What a session has on disk while it runs, and its log, which stays.
///
/// | Path | What |
/// |---|---|
/// | `images/` | converted images |
/// | `vms/` | the jails of the VMs |
/// | `work/<name>/` | the session's files, gone with it |
/// | `sessions/<name>.jsonl` | its log |
pub(crate) struct SessionDir {
    /// The session's name.
    pub name: String,
    pub work: PathBuf,
    pub log: PathBuf,
    /// Held as long as the session lives, so that another one can tell what was left behind.
    _lock: File,
}

impl SessionDir {
    /// Makes the directories and the empty log, and removes what sessions left behind that were killed.
    pub fn create(state: &Path, user: &User) -> Result<(Self, File)> {
        let (work, sessions) = (state.join("work"), state.join("sessions"));
        for dir in [state, &work, &sessions] {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(dir)
                .map_err(|e| Error::io(&format!("create {}", dir.display()), e))?;
        }
        let failed = |e| Error::io(&format!("prepare a session in {}", state.display()), e);
        // One at a time: a directory without a lock is one that was left behind.
        let all = File::create(work.join(".lock")).map_err(failed)?;
        all.lock().map_err(failed)?;
        sweep(&work).map_err(failed)?;

        loop {
            let name = random_name().map_err(failed)?;
            let log = sessions.join(format!("{name}.jsonl"));
            let file = match OpenOptions::new().append(true).create_new(true).mode(0o600).open(&log) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                other => other.map_err(failed)?,
            };
            user.give(&log).map_err(failed)?;
            let work = work.join(&name);
            // The user has to get to the directory in it that belongs to them.
            DirBuilder::new().mode(0o711).create(&work).map_err(failed)?;
            let lock = File::create(work.join("lock")).map_err(failed)?;
            lock.lock().map_err(failed)?;
            let dir = Self {
                name,
                work,
                log,
                _lock: lock,
            };
            return Ok((dir, file));
        }
    }
}

impl Drop for SessionDir {
    fn drop(&mut self) {
        workspace::remove(&self.work);
    }
}

fn sweep(work: &Path) -> io::Result<()> {
    for entry in fs::read_dir(work)? {
        let path = entry?.path();
        if !path.is_dir() {
            continue;
        }
        let dead = match File::open(path.join("lock")) {
            Ok(lock) => !matches!(lock.try_lock(), Err(TryLockError::WouldBlock)),
            Err(e) => e.kind() == io::ErrorKind::NotFound,
        };
        if dead {
            workspace::remove(&path);
        }
    }
    Ok(())
}

/// Six hexadecimal digits. Whether they are taken already shows when the log is made.
fn random_name() -> io::Result<String> {
    let mut bytes = [0; 3];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_dead_session_left_is_removed_and_a_live_one_stays() {
        let state = std::env::temp_dir().join(format!("moat-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        let user = User::current().expect("user");
        let (alive, _log) = SessionDir::create(&state, &user).expect("create");
        let dead = state.join("work/dead");
        fs::create_dir(&dead).expect("mkdir");
        fs::write(dead.join("lock"), "").expect("write");
        fs::create_dir(state.join("work/deader")).expect("mkdir");

        let (other, _log) = SessionDir::create(&state, &user).expect("create");
        assert_ne!(alive.name, other.name);
        assert!(alive.work.is_dir() && other.work.is_dir());
        assert!(!dead.exists() && !state.join("work/deader").exists());

        let (work, log) = (alive.work.clone(), alive.log.clone());
        drop(alive);
        assert!(!work.exists());
        assert!(log.exists(), "the log stays");
        fs::remove_dir_all(&state).expect("clean up");
    }
}
