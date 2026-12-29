//! Moat's own directory in the user's home.

pub(crate) mod label;
pub(crate) mod outputs;

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Read, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::state::label::{Label, Names};
use crate::{Error, Result, files};

/// What a session has on disk while it runs, and its log, which stays.
///
/// | Path | What |
/// |---|---|
/// | `images/` | converted images |
/// | `work/<name>/` | the session's files, gone with it, and what the user calls it (`label`) |
/// | `run/<name>` | the socket of a running session |
/// | `sessions/<name>.jsonl` | its log |
/// | `sessions/<name>.txt` | what it said to the user |
/// | `outputs/<name>/` | files that it has brought, which stay ([`crate::output`]) |
/// | `policies/` | which policies the user has agreed to ([`crate::agreed`]) |
/// | `sign-ins/` | for which repositories a sign-in is kept, and on macOS the disks with them ([`crate::sign_ins`]) |
pub(crate) struct SessionDir {
    /// The session's name.
    pub name: String,
    /// What the user calls it.
    pub label: Option<Label>,
    pub work: PathBuf,
    pub log: PathBuf,
    pub socket: PathBuf,
    /// Held as long as the session lives, so that another one can tell what was left behind.
    _lock: File,
}

/// Where the user's answers about policies are, below the state directory.
const POLICIES: &str = "policies";
/// Where it is written down which sign-ins are kept, below the state directory.
const SIGN_INS: &str = "sign-ins";
/// Where the files are that sessions have brought, below the state directory.
const OUTPUTS: &str = "outputs";
/// The file with what the user calls a session, in its directory.
const LABEL: &str = "label";
/// More than so many of the largest files need.
const MAX_FILE: u64 = 16 << 20;

/// Makes the directories below `state` that every session uses. This comes before anything else makes some there.
pub(crate) fn prepare(state: &Path) -> Result<()> {
    let images = state.join("images");
    let dirs = [
        state.join("work"),
        sockets(state),
        logs(state),
        state.join(POLICIES),
        state.join(SIGN_INS),
        outputs_in(state),
    ];
    let failed = |dir: &Path, e| Error::io(&format!("create {}", dir.display()), e);
    let make = |dir: &Path| DirBuilder::new().recursive(true).mode(0o700).create(dir);
    make(state).map_err(|e| failed(state, e))?;
    for dir in dirs.iter().chain([&images]) {
        make(dir).map_err(|e| failed(dir, e))?;
    }
    for dir in [state].into_iter().chain(dirs.iter().map(PathBuf::as_path)) {
        check(dir)?;
    }
    self::images(state)?;
    for dir in &dirs {
        fs::set_permissions(dir, Permissions::from_mode(0o700)).map_err(|e| failed(dir, e))?;
    }
    Ok(())
}

/// Where the converted images are, if there are any yet. It fails if others could have put some there.
pub(crate) fn images(state: &Path) -> Result<PathBuf> {
    let dir = state.join("images");
    if state.exists() {
        check(state)?;
    }
    if dir.exists() {
        // An older version of Moat has made it with the rights that all files of the user get.
        fs::set_permissions(&dir, Permissions::from_mode(0o700))
            .map_err(|e| Error::io(&format!("keep others out of {}", dir.display()), e))?;
        check(&dir)?;
    }
    Ok(dir)
}

/// Where the user's answers about policies are, if there are any yet. It fails if others could have put some there.
pub(crate) fn policies(state: &Path) -> Result<PathBuf> {
    private(state, POLICIES)
}

/// Where it is written down which sign-ins are kept, if there are any yet. It fails if others could have put some there.
pub(crate) fn sign_ins(state: &Path) -> Result<PathBuf> {
    private(state, SIGN_INS)
}

/// Where the files are that sessions have brought. It fails if others could have put some there.
pub(crate) fn outputs(state: &Path) -> Result<PathBuf> {
    private(state, OUTPUTS)
}

/// The same without a look at it.
pub(crate) fn outputs_in(state: &Path) -> PathBuf {
    state.join(OUTPUTS)
}

fn private(state: &Path, name: &str) -> Result<PathBuf> {
    let dir = state.join(name);
    for dir in [state, &dir] {
        if dir.exists() {
            check(dir)?;
        }
    }
    Ok(dir)
}

fn check(dir: &Path) -> Result<()> {
    if is_ours(dir) {
        return Ok(());
    }
    Err(Error::Invalid(format!(
        "others can change {}. Moat needs a directory that belongs to you and that only you can write to",
        dir.display()
    )))
}

/// Whether this directory is the user's and nobody else can write to it. In any other one, what looks like a session can
/// be somebody else's. It can be behind a link that the user has made.
pub(crate) fn is_ours(dir: &Path) -> bool {
    let user = rustix::process::geteuid().as_raw();
    fs::symlink_metadata(dir).is_ok_and(|link| link.uid() == user)
        && fs::metadata(dir).is_ok_and(|dir| dir.is_dir() && dir.uid() == user && dir.mode() & 0o022 == 0)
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

/// Runs `run` with a path to the same socket that fits into an address, which holds 103 bytes on macOS.
#[cfg(not(target_os = "linux"))]
pub(crate) fn with_address<T>(socket: &Path, run: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
    if socket.as_os_str().len() <= 100 {
        return run(socket);
    }
    through_link(socket, run)
}

/// As [`with_address`], for systems without `/proc`: through a link to the directory, which is there only meanwhile.
#[cfg(any(test, not(target_os = "linux")))]
fn through_link<T>(socket: &Path, run: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
    let (Some(dir), Some(name)) = (socket.parent(), socket.file_name()) else {
        return run(socket);
    };
    // It fails if something has the name already. On macOS the directory is the user's own. Where it is everybody's,
    // nobody else can replace what is in it.
    let link = std::env::temp_dir().join(format!("moat-{}", random_name()?));
    std::os::unix::fs::symlink(std::path::absolute(dir)?, &link)?;
    let result = run(&link.join(name));
    let _ = fs::remove_file(&link);
    result
}

/// Where the logs of the sessions are, and what the sessions said.
pub(crate) fn logs(state: &Path) -> PathBuf {
    state.join("sessions")
}

/// What the user calls the session with this name, as long as it runs.
pub(crate) fn label(state: &Path, name: &str) -> Option<Label> {
    read_label(&state.join("work").join(name))
}

fn read_label(work: &Path) -> Option<Label> {
    read(&work.join(LABEL)).ok().flatten()
}

/// The files in a directory below `state`, and their names. None if somebody else could have put them there.
pub(crate) fn files(state: &Path, dir: &Path) -> Vec<(String, PathBuf)> {
    if !is_ours(state) || !is_ours(dir) {
        return Vec::new();
    }
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .filter_map(|entry| Some((entry.file_name().into_string().ok()?, entry.path())))
        .collect()
}

/// Whether the session with this name lives, in this process or in another one.
pub(crate) fn is_alive(state: &Path, name: &str) -> bool {
    !is_dead(&state.join("work").join(name))
}

/// Whether nobody holds the lock of the session with this directory. One that is just starting may not have it yet, but
/// then it has [`lock_all`].
fn is_dead(work: &Path) -> bool {
    match File::open(work.join("lock")) {
        Ok(lock) => !matches!(lock.try_lock(), Err(TryLockError::WouldBlock)),
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    }
}

/// Waits until nobody else starts a session or removes something of one. That lasts as long as the file is open.
pub(crate) fn lock_all(state: &Path) -> io::Result<File> {
    let all = lock_file(&state.join("work/.lock"))?;
    all.lock()?;
    Ok(all)
}

/// Waits until nobody else changes which sign-ins are kept, or makes or removes the key for them. It is not
/// [`lock_all`], because macOS may ask the user about the keychain meanwhile. The directory has to be there.
pub(crate) fn lock_sign_ins(state: &Path) -> io::Result<File> {
    let lock = lock_file(&state.join(SIGN_INS).join(".lock"))?;
    lock.lock()?;
    Ok(lock)
}

/// Whoever can open a lock can also hold it.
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
    /// [`prepare`] comes before. `taken` says of a name whether an older session, whose log is gone, has left something
    /// under it. It fails if another session that runs has the same `label`.
    pub fn create(state: &Path, label: Option<Label>, taken: impl Fn(&str) -> Result<bool>) -> Result<(Self, File)> {
        let (work, sessions) = (state.join("work"), logs(state));
        let failed = |e| Error::io(&format!("prepare a session in {}", state.display()), e);
        // One at a time: a directory without a lock is one that was left behind.
        let _all = lock_all(state).map_err(failed)?;
        sweep(&work, &sockets(state)).map_err(failed)?;
        let outputs = outputs_in(state);
        self::outputs::sweep(&outputs, |name| is_dead(&work.join(name))).map_err(failed)?;
        // Those that are left live, and nobody else starts one now.
        if let Some(label) = &label
            && let Some(other) = who_has(&work, label).map_err(failed)?
        {
            return Err(Error::Session(format!(
                "session {other} is called {label} already. Take another name, or end that one with moat stop {other}"
            )));
        }

        loop {
            let name = random_name().map_err(failed)?;
            let log = sessions.join(format!("{name}.jsonl"));
            let is_there = |extension| fs::symlink_metadata(log.with_extension(extension)).is_ok();
            if is_there("txt")
                || is_there("bundle")
                || self::outputs::is_taken(&outputs, &name).map_err(failed)?
                || taken(&name)?
            {
                continue;
            }
            let file = match OpenOptions::new().append(true).create_new(true).mode(0o600).open(&log) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                other => other.map_err(failed)?,
            };
            let work = work.join(&name);
            fs::create_dir(&work).map_err(failed)?;
            let lock = lock_file(&work.join("lock")).map_err(failed)?;
            lock.lock().map_err(failed)?;
            if label.is_some() {
                write(&work.join(LABEL), &label).map_err(failed)?;
            }
            let socket = sockets(state).join(&name);
            let dir = Self {
                name,
                label,
                work,
                log,
                socket,
                _lock: lock,
            };
            return Ok((dir, file));
        }
    }

    /// Makes the file for what the session says to the user, who can read it later.
    pub fn words(&self) -> Result<File> {
        let path = self.log.with_extension("txt");
        let failed = |e| Error::io(&format!("create {}", path.display()), e);
        let mut options = OpenOptions::new();
        options
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(failed)
    }

    pub fn names(&self) -> Names<'_> {
        Names::new(&self.name, self.label.as_ref())
    }

    /// The name as a number, which it is.
    pub fn number(&self) -> u32 {
        u32::from_str_radix(&self.name, 16).unwrap_or_default()
    }
}

impl Drop for SessionDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
        files::remove(&self.work);
    }
}

/// The digits of the session that has this name from the user.
fn who_has(work: &Path, label: &Label) -> io::Result<Option<String>> {
    for entry in fs::read_dir(work)? {
        let entry = entry?;
        if read_label(&entry.path()).as_ref() == Some(label) {
            return Ok(Some(entry.file_name().to_string_lossy().into_owned()));
        }
    }
    Ok(None)
}

fn sweep(work: &Path, sockets: &Path) -> io::Result<()> {
    for entry in fs::read_dir(work)? {
        let path = entry?.path();
        if !path.is_dir() {
            continue;
        }
        if is_dead(&path) {
            files::remove(&path);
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
pub(crate) fn random_name() -> io::Result<String> {
    files::random::<3>().map(|bytes| hex(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What a file about the repository with this directory of Git is called, without an extension.
pub(crate) fn name_for(git: &Path) -> String {
    hex(&Sha256::digest(git.as_os_str().as_encoded_bytes()))
}

/// Reads a file of [`write()`]. One that is missing or broken says nothing.
pub(crate) fn read<T: DeserializeOwned + Default>(file: &Path) -> io::Result<T> {
    let mut text = Vec::new();
    match File::open(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        file => file?.take(MAX_FILE).read_to_end(&mut text)?,
    };
    Ok(serde_json::from_slice(&text).unwrap_or_default())
}

/// Another session can read the file at any time, so it is replaced as a whole.
pub(crate) fn write(file: &Path, content: &impl Serialize) -> io::Result<()> {
    let new = file.with_extension(format!("{}.new", std::process::id()));
    let _ = fs::remove_file(&new);
    let mut out = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    let written = out
        .write_all(&serde_json::to_vec(content)?)
        .and_then(|()| fs::rename(&new, file));
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_dead_session_left_is_removed_and_a_live_one_stays() {
        let state = std::env::temp_dir().join(format!("moat-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        prepare(&state).expect("prepare");
        let (alive, _log) = SessionDir::create(&state, None, |_| Ok(false)).expect("create");
        let dead = state.join("work/dead");
        fs::create_dir(&dead).expect("mkdir");
        fs::write(dead.join("lock"), "").expect("write");
        fs::create_dir(state.join("work/deader")).expect("mkdir");
        for name in ["dead", "gone", &alive.name] {
            fs::write(sockets(&state).join(name), "").expect("write");
        }

        let (other, _log) = SessionDir::create(&state, None, |_| Ok(false)).expect("create");
        assert_ne!(alive.name, other.name);
        assert_eq!(format!("{:06x}", other.number()), other.name);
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

    /// An older session has left its branch or its result, but its log is gone.
    #[test]
    fn a_name_is_not_used_again_as_long_as_something_has_it() {
        use std::cell::RefCell;

        let state = std::env::temp_dir().join(format!("moat-names-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        prepare(&state).expect("prepare");
        let asked = RefCell::new(Vec::new());
        let taken = |name: &str| {
            assert!(label::is_name(name), "{name}");
            asked.borrow_mut().push(name.to_owned());
            let count = asked.borrow().len();
            if count == 3 {
                // Whoever looks for the name later would find this.
                fs::write(logs(&state).join(format!("{name}.bundle")), "").expect("write");
            }
            Ok(count < 4)
        };
        let (dir, _log) = SessionDir::create(&state, None, taken).expect("create");
        assert_eq!(asked.borrow().last(), Some(&dir.name));
        assert_eq!(asked.borrow().len(), 4);
        assert_eq!(
            fs::read_dir(logs(&state)).expect("read").count(),
            2,
            "one log, one bundle"
        );
        assert!(is_alive(&state, &dir.name) && !is_alive(&state, &asked.borrow()[0]));

        let failed = SessionDir::create(&state, None, |_| Err(Error::Invalid("no Git".to_owned())));
        assert!(failed.is_err());
        drop(dir);
        fs::remove_dir_all(&state).expect("clean up");
    }

    #[test]
    fn only_one_running_session_has_a_name() {
        let state = std::env::temp_dir().join(format!("moat-labels-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        prepare(&state).expect("prepare");
        let start = |label: &str| {
            let label = Some(label.parse().expect("a name"));
            SessionDir::create(&state, label, |_| Ok(false)).map(|(dir, _)| dir)
        };
        // All at the same moment.
        let started: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8).map(|_| scope.spawn(|| start("fix-login"))).collect();
            threads.into_iter().map(|thread| thread.join().expect("join")).collect()
        });
        let (mut good, bad): (Vec<_>, Vec<_>) = started.into_iter().partition(Result::is_ok);
        assert_eq!((good.len(), bad.len()), (1, 7));
        let first = good.remove(0).expect("the first");
        for error in bad {
            let error = error.err().expect("an error").to_string();
            assert!(
                error.contains(&format!("session {} is called fix-login", first.name)),
                "{error}"
            );
        }
        assert_eq!(
            fs::read_dir(logs(&state)).expect("read").count(),
            1,
            "no log of the others"
        );
        assert_eq!(label(&state, &first.name), first.label);
        let other = start("fix-login-2").expect("another name");
        assert_eq!(label(&state, "00000a"), None);

        // A name that nobody has checked is none.
        fs::write(other.work.join(LABEL), r#""../\u001b[2J""#).expect("write");
        assert_eq!(label(&state, &other.name), None);

        let name = first.name.clone();
        drop(first);
        assert_eq!(label(&state, &name), None);
        // One that was killed leaves its directory, but not its lock.
        let killed = state.join("work/00000a");
        fs::create_dir(&killed).expect("mkdir");
        fs::write(killed.join("lock"), "").expect("write");
        fs::write(killed.join(LABEL), r#""fix-login""#).expect("write");
        let again = start("fix-login").expect("the name is free again");
        assert_ne!(again.name, name);
        drop((again, other));
        fs::remove_dir_all(&state).expect("clean up");
    }

    /// An address has room for about 100 bytes, and the user's directory can have a longer path.
    #[test]
    fn a_socket_with_a_long_path() {
        use std::os::unix::net::{UnixListener, UnixStream};

        let state = std::env::temp_dir().join(format!("moat-long-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        let dir = state.join("d".repeat(120));
        fs::create_dir_all(&dir).expect("create");
        for (name, linked) in [("a", false), ("b", true)] {
            let socket = dir.join(name);
            let mut used = PathBuf::new();
            let bind = |path: &Path| UnixListener::bind(path);
            let connect = |path: &Path| {
                path.clone_into(&mut used);
                UnixStream::connect(path)
            };
            let _listener = if linked {
                through_link(&socket, bind)
            } else {
                with_address(&socket, bind)
            }
            .expect("bind");
            assert!(socket.exists());
            if linked {
                through_link(&socket, connect)
            } else {
                with_address(&socket, connect)
            }
            .expect("connect");
            assert!(
                fs::symlink_metadata(used.parent().expect("a directory")).is_err(),
                "{used:?} is left"
            );
        }
        fs::remove_dir_all(&state).expect("clean up");
    }

    /// The files are the user's business: what an agent has done, and which hosts it has asked for.
    #[test]
    fn nobody_else_can_look() {
        let state = std::env::temp_dir().join(format!("moat-private-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        prepare(&state).expect("prepare");
        let (dir, _log) = SessionDir::create(&state, None, |_| Ok(false)).expect("create");
        drop(dir.words().expect("words"));
        for path in [&state, &sockets(&state), &dir.log, &dir.log.with_extension("txt")] {
            let mode = fs::metadata(path).expect("metadata").mode();
            assert_eq!(mode & 0o077, 0, "{}", path.display());
        }
        drop(dir);

        // Somebody else was there first, or could be there now.
        fs::set_permissions(sockets(&state), Permissions::from_mode(0o777)).expect("chmod");
        let error = prepare(&state).expect_err("others can write there").to_string();
        assert!(error.contains("/run"), "{error}");
        fs::set_permissions(sockets(&state), Permissions::from_mode(0o755)).expect("chmod");
        prepare(&state).expect("others can only read there");
        assert_eq!(fs::metadata(sockets(&state)).expect("metadata").mode() & 0o777, 0o700);

        // Older versions made this one so where the umask is 002, which says nothing about who was there.
        let images = state.join("images");
        fs::set_permissions(&images, Permissions::from_mode(0o775)).expect("chmod");
        prepare(&state).expect("it is the user's");
        assert_eq!(fs::metadata(&images).expect("metadata").mode() & 0o777, 0o700);
        assert_eq!(super::images(&state).expect("the same"), images);

        // The user has them on another disk.
        let link = state.with_extension("link");
        std::os::unix::fs::symlink(&state, &link).expect("link");
        prepare(&link).expect("the user's own link");
        fs::set_permissions(&state, Permissions::from_mode(0o777)).expect("chmod");
        assert!(!is_ours(&link));
        let error = super::images(&state).expect_err("others can write there").to_string();
        assert!(error.contains("others can change"), "{error}");
        fs::remove_file(&link).expect("clean up");
        fs::remove_dir_all(&state).expect("clean up");
        assert!(!is_ours(Path::new("/tmp")) && !is_ours(&state));
        super::images(&state).expect("there are none");
        assert!(!state.exists());
    }
}
