//! Small disks that outlive a VM: what a session keeps for the next one, which is how somebody stays signed in
//! (`docs/sign-ins.md`). A VM writes to them, so what is in them is an attacker's. Nothing on this machine reads it.
//!
//! A disk is a file in the directory of its user, and its name is a number that the caller has made up. At most one VM
//! has it at a time: whoever holds the lock on the file next to it. The lock is not on the disk itself, because
//! Virtualization.framework refuses a disk that somebody else has locked.

use std::fs::{self, DirBuilder, File, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How large each of them is. That is far more than a sign-in needs, and less than that no image is.
pub const KEPT_SIZE: u64 = 1 << 20;
/// How many of them a user has at most. The one that was not used for the longest time makes room.
const MAX: usize = 64;
/// Those that no VM had for so long are removed. The sign-ins in them last about as long.
const MAX_AGE: Duration = Duration::from_secs(30 * 86_400);
/// Whoever holds the lock on this file may change which disks there are. Nobody holds it for long. The lock on a disk is
/// on a file with this extension.
const LOCK: &str = "lock";

/// A disk for one VM. No other one gets it as long as this exists.
#[derive(Debug)]
pub struct Kept {
    pub(crate) path: PathBuf,
    _lock: File,
}

impl Kept {
    /// Where it is. A VM that starts with it can write to it.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// The disk with this number in `dir`, a new and empty one if there is none. Nothing if another VM has it.
pub fn take(dir: &Path, number: u64) -> io::Result<Option<Kept>> {
    let _changing = lock(dir)?;
    let path = dir.join(name(number));
    let Some(lock) = lock_of(&path)? else {
        return Ok(None);
    };
    let mut options = File::options();
    options.write(true);
    match options.open(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => make_room(dir)?,
        Err(e) => return Err(e),
        Ok(file) => {
            if file.metadata()?.len() == KEPT_SIZE {
                file.set_modified(SystemTime::now())?;
                return Ok(Some(Kept { path, _lock: lock }));
            }
            // Somebody has broken out of a VM and made it larger. That is no disk of ours any more.
            fs::remove_file(&path)?;
        }
    }
    let file = options.create_new(true).mode(0o600).open(&path)?;
    file.set_len(KEPT_SIZE)?;
    Ok(Some(Kept { path, _lock: lock }))
}

/// Removes the disk with this number in `dir`, and returns whether there was one. A VM that runs goes on with it, but then
/// it is gone with the VM.
pub fn forget(dir: &Path, number: u64) -> io::Result<bool> {
    if !dir.exists() {
        return Ok(false);
    }
    let _changing = lock(dir)?;
    let path = dir.join(name(number));
    let is_there = path.exists();
    if is_there {
        remove(&path)?;
    }
    Ok(is_there)
}

/// Removes the disks in `dir` that no VM had for a long time.
pub fn remove_old(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let _changing = lock(dir)?;
    for (used, path) in disks(dir)? {
        if SystemTime::now().duration_since(used).unwrap_or_default() > MAX_AGE
            && let Some(_lock) = lock_of(&path)?
        {
            remove(&path)?;
        }
    }
    Ok(())
}

fn name(number: u64) -> String {
    format!("{number:016x}")
}

fn lock(dir: &Path) -> io::Result<File> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    // Never removed: a lock on a file that is gone would lock nothing.
    let lock = lock_file(&dir.join(LOCK))?;
    lock.lock()?;
    Ok(lock)
}

fn lock_file(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.write(true).create(true).truncate(false).mode(0o600).open(path)
}

/// The lock on a disk, until it is dropped. Nothing if a VM has the disk.
fn lock_of(disk: &Path) -> io::Result<Option<File>> {
    let file = lock_file(&disk.with_extension(LOCK))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

/// Removes a disk and its lock. If a VM still has both, the next one with the same number gets others.
fn remove(disk: &Path) -> io::Result<()> {
    fs::remove_file(disk)?;
    match fs::remove_file(disk.with_extension(LOCK)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Leaves room for one more. One that a VM has stays, because what the VM writes to it would be lost.
fn make_room(dir: &Path) -> io::Result<()> {
    let disks = disks(dir)?;
    let mut too_many = (disks.len() + 1).saturating_sub(MAX);
    for (_, path) in &disks {
        if too_many == 0 {
            break;
        }
        if let Some(_lock) = lock_of(path)? {
            remove(path)?;
            too_many -= 1;
        }
    }
    Ok(())
}

/// The disks with the time of their last use, the oldest first.
fn disks(dir: &Path) -> io::Result<Vec<(SystemTime, PathBuf)>> {
    let mut disks = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_name() != LOCK && path.extension().is_none() {
            disks.push((entry.metadata()?.modified()?, path));
        }
    }
    disks.sort();
    Ok(disks)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{FileExt, MetadataExt};
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// A directory that is gone after the test.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            static COUNT: AtomicU32 = AtomicU32::new(0);
            let number = COUNT.fetch_add(1, Ordering::Relaxed);
            Self(std::env::temp_dir().join(format!("moat-kept-{}-{number}", std::process::id())))
        }

        fn take(&self, number: u64) -> Option<Kept> {
            take(&self.0, number).expect("take")
        }

        /// Makes the disk look as if no VM had it for so many days.
        fn age(&self, number: u64, days: u64) {
            let file = File::options().write(true).open(self.0.join(name(number)));
            let used = SystemTime::now() - Duration::from_secs(days * 86_400);
            file.and_then(|file| file.set_modified(used)).expect("set the time");
        }

        fn has(&self, number: u64) -> bool {
            self.0.join(name(number)).exists()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write(kept: &Kept, text: &str) {
        let file = File::options().write(true).open(kept.path()).expect("open");
        file.write_all_at(text.as_bytes(), 0).expect("write");
    }

    fn read(kept: &Kept) -> String {
        let content = fs::read(kept.path()).expect("read");
        assert_eq!(content.len() as u64, KEPT_SIZE);
        String::from_utf8_lossy(&content).trim_end_matches('\0').to_owned()
    }

    #[test]
    fn a_disk_is_there_for_the_next_vm() {
        let dir = Dir::new();
        let first = dir.take(1).expect("a disk");
        assert_eq!(read(&first), "");
        write(&first, "signed in");
        drop(first);
        assert_eq!(read(&dir.take(1).expect("the same disk")), "signed in");
        assert_eq!(read(&dir.take(2).expect("another disk")), "");
        let mode = |path: &Path| fs::metadata(path).expect("metadata").mode() & 0o777;
        assert_eq!((mode(&dir.0), mode(&dir.0.join(name(1)))), (0o700, 0o600));
    }

    #[test]
    fn only_one_vm_has_it() {
        let dir = Dir::new();
        let first = dir.take(1).expect("a disk");
        assert!(dir.take(1).is_none());
        assert!(dir.take(2).is_some());
        drop(first);
        assert!(dir.take(1).is_some());
    }

    /// Whoever has taken over Firecracker can do that to the file. The next VM must not get it.
    #[test]
    fn a_disk_of_another_size_is_replaced() {
        let dir = Dir::new();
        for size in [0, KEPT_SIZE - 1, KEPT_SIZE + 1, 50 << 30] {
            let kept = dir.take(1).expect("a disk");
            write(&kept, "odd");
            let file = File::options().write(true).open(kept.path()).expect("open");
            file.set_len(size).expect("set the size");
            drop(kept);
            assert_eq!(read(&dir.take(1).expect("a new disk")), "", "{size}");
        }
    }

    #[test]
    fn what_nobody_uses_goes() {
        let dir = Dir::new();
        for number in 1..=3 {
            drop(dir.take(number));
        }
        dir.age(1, 31);
        dir.age(2, 29);
        dir.age(3, 31);
        // A VM that runs for so long still has its own.
        let runs = lock_of(&dir.0.join(name(3))).expect("lock");
        assert!(runs.is_some());
        remove_old(&dir.0).expect("remove");
        assert_eq!([1, 2, 3].map(|number| dir.has(number)), [false, true, true]);
        // The lock of the directory, and two disks with theirs.
        assert_eq!(fs::read_dir(&dir.0).expect("read").count(), 5);
    }

    #[test]
    fn a_user_has_so_many() {
        let dir = Dir::new();
        for number in 0..MAX as u64 {
            drop(dir.take(number));
        }
        // The oldest one is in use.
        let runs = dir.take(3);
        dir.age(3, 5);
        dir.age(5, 2);
        // One that is there already takes no room.
        drop(dir.take(7));
        assert!(dir.has(5));
        drop(dir.take(1000));
        assert!(!dir.has(5) && dir.has(3) && dir.has(1000));
        drop(runs);
        assert_eq!(disks(&dir.0).expect("list").len(), MAX);
    }

    #[test]
    fn one_is_forgotten_even_if_a_vm_has_it() {
        let dir = Dir::new();
        let forget = |number| forget(&dir.0, number).expect("forget");
        assert!(!forget(1));
        remove_old(&dir.0).expect("nothing there");
        assert!(!dir.0.exists());
        let runs = dir.take(1).expect("a disk");
        drop(dir.take(2));
        assert!(forget(1) && !forget(1));
        assert!(!dir.has(1) && dir.has(2));
        // The next VM gets a new one, whatever the first one still writes.
        assert_eq!(read(&dir.take(1).expect("a new disk")), "");
        drop(runs);
    }
}
