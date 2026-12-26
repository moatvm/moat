//! Moat's directories on this machine.

use std::fs::{self, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::user::{self, User};
use crate::{Error, Result, workspace};

/// What a session has on disk while it runs, and its log, which stays.
///
/// | Path | What |
/// |---|---|
/// | `images/` | converted images |
/// | `vms/` | the jails of the VMs |
/// | `work/<name>/` | the session's files, gone with it |
/// | `run/<name>` | the socket of a running session |
/// | `sessions/<name>.jsonl` | its log |
/// | `sessions/<name>.txt` | what it said to the user |
pub(crate) struct SessionDir {
    /// The session's name.
    pub name: String,
    pub work: PathBuf,
    pub log: PathBuf,
    pub socket: PathBuf,
    /// Held as long as the session lives, so that another one can tell what was left behind.
    _lock: File,
}

/// Makes the directories below `state` that every session uses. This comes before anything else makes some there.
pub(crate) fn prepare(state: &Path) -> Result<()> {
    let make = |dir: &Path, mode| make_dir(dir, mode).map_err(|e| Error::io(&format!("create {}", dir.display()), e));
    if !state.is_dir() {
        if let Some(parent) = state.parent() {
            fs::create_dir_all(parent).map_err(|e| Error::io(&format!("create {}", parent.display()), e))?;
        }
        // On macOS everything in it is the user's, also the disks of the VMs, so nobody else gets in at all.
        make(state, if cfg!(target_os = "macos") { 0o700 } else { 0o755 })?;
    }
    // Nobody else needs to know which sessions there are.
    make(&state.join("work"), 0o711)?;
    // The user looks for sessions here. Each socket belongs to its user.
    make(&sockets(state), 0o755)?;
    make(&state.join("sessions"), 0o755)
}

/// Where the sockets of the running sessions are, each under the name of its session.
pub(crate) fn sockets(state: &Path) -> PathBuf {
    state.join("run")
}

/// Runs `run` with a path to the same socket that fits into an address, which holds about 100 bytes.
#[cfg(target_os = "linux")]
pub(crate) fn with_address<T>(socket: &Path, run: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
    let (Some(dir), Some(name)) = (socket.parent(), socket.file_name()) else {
        return run(socket);
    };
    if socket.as_os_str().len() <= 100 {
        return run(socket);
    }
    let dir = File::open(dir)?;
    run(&Path::new("/proc/self/fd").join(dir.as_raw_fd().to_string()).join(name))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn with_address<T>(socket: &Path, run: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
    run(socket)
}

/// Makes a directory with exactly this mode, or gives it that mode. The umask can take away what the user needs: with
/// `sudo` it is usually theirs.
fn make_dir(dir: &Path, mode: u32) -> io::Result<()> {
    match fs::create_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => {}
        other => other?,
    }
    fs::set_permissions(dir, Permissions::from_mode(mode))
}

/// A lock is root's. Whoever can open one can also hold it.
fn lock_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

impl SessionDir {
    /// Makes the session's directory and the empty log, and removes what sessions left behind that were killed.
    /// [`prepare`] comes before.
    pub fn create(state: &Path, user: &User) -> Result<(Self, File)> {
        let (work, sessions) = (state.join("work"), state.join("sessions"));
        let failed = |e| Error::io(&format!("prepare a session in {}", state.display()), e);
        // One at a time: a directory without a lock is one that was left behind.
        let all = lock_file(&work.join(".lock")).map_err(failed)?;
        all.lock().map_err(failed)?;
        sweep(&work, &sockets(state)).map_err(failed)?;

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
            make_dir(&work, 0o711).map_err(failed)?;
            let lock = lock_file(&work.join("lock")).map_err(failed)?;
            lock.lock().map_err(failed)?;
            let socket = sockets(state).join(&name);
            let dir = Self {
                name,
                work,
                log,
                socket,
                _lock: lock,
            };
            // Better now than when the agent has done its work.
            let mut enter = user.command("sh");
            enter.args(["-c", r#"cd "$1""#, "moat"]).arg(&dir.work);
            user::output(&mut enter, Duration::from_secs(30)).map_err(|e| {
                let state = state.display();
                Error::Workspace(format!(
                    "the user cannot get into {state}, where the result will be: {e}"
                ))
            })?;
            return Ok((dir, file));
        }
    }

    /// Makes the file for what the session says to the user, who can read it later.
    pub fn words(&self, user: &User) -> Result<File> {
        let path = self.log.with_extension("txt");
        let failed = |e| Error::io(&format!("create {}", path.display()), e);
        let mut options = OpenOptions::new();
        let file = options.append(true).create_new(true).mode(0o600).open(&path);
        let file = file.map_err(failed)?;
        user.give_file(&file).map_err(failed)?;
        Ok(file)
    }
}

impl Drop for SessionDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
        workspace::remove(&self.work);
    }
}

fn sweep(work: &Path, sockets: &Path) -> io::Result<()> {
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
    for entry in fs::read_dir(sockets)? {
        let entry = entry?;
        if !work.join(entry.file_name()).is_dir() {
            match fs::remove_file(entry.path()) {
                // A session that ends removes its own.
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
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
        prepare(&state).expect("prepare");
        let (alive, _log) = SessionDir::create(&state, &user).expect("create");
        let dead = state.join("work/dead");
        fs::create_dir(&dead).expect("mkdir");
        fs::write(dead.join("lock"), "").expect("write");
        fs::create_dir(state.join("work/deader")).expect("mkdir");
        for name in ["dead", "gone", &alive.name] {
            fs::write(sockets(&state).join(name), "").expect("write");
        }

        let (other, _log) = SessionDir::create(&state, &user).expect("create");
        assert_ne!(alive.name, other.name);
        assert!(alive.work.is_dir() && other.work.is_dir());
        assert!(!dead.exists() && !state.join("work/deader").exists());

        let left: Vec<_> = fs::read_dir(sockets(&state)).expect("read").flatten().collect();
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(alive.socket.exists());

        let (work, log) = (alive.work.clone(), alive.log.clone());
        drop(alive);
        assert!(!work.exists() && fs::read_dir(sockets(&state)).expect("read").next().is_none());
        assert!(log.exists(), "the log stays");
        fs::remove_dir_all(&state).expect("clean up");
    }

    /// The user's Git has to get to the session's directory, whatever the umask of `sudo` is. To set one here would
    /// change it for all tests, so the directories start with the modes it would have left.
    #[test]
    fn directories_of_a_strict_umask_are_opened() {
        let state = std::env::temp_dir().join(format!("moat-umask-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        let mode = |dir: &Path| fs::metadata(dir).expect("metadata").permissions().mode() & 0o777;
        fs::create_dir(&state).expect("mkdir");
        for dir in ["work", "sessions"] {
            fs::create_dir(state.join(dir)).expect("mkdir");
            fs::set_permissions(state.join(dir), Permissions::from_mode(0o700)).expect("chmod");
        }
        prepare(&state).expect("prepare");
        let (dir, _log) = SessionDir::create(&state, &User::current().expect("user")).expect("create");
        assert_eq!(mode(&state.join("work")), 0o711);
        assert_eq!(mode(&state.join("sessions")), 0o755);
        assert_eq!(mode(&dir.work), 0o711);
        assert_eq!(mode(&dir.work.join("lock")), 0o600);
        drop(dir);
        fs::remove_dir_all(&state).expect("clean up");
    }
}
