//! Copies of images that VMs read and nobody writes. All VMs of a user that start from the same image share one, so only
//! the first of them has to wait for it.
//!
//! They are at `<dir>/bases/<user>/`. A copy is named after what the kernel says about the image's file: its device,
//! inode, size, and the time of its last change, which nobody can set. So whoever has the image open gets the copy of
//! exactly this file, and there is no name or number that could be wrong or made up. Users do not share copies: one who
//! puts something odd there, for example with a file system of their own, does so only for themselves.

use std::fs::{self, DirBuilder, File, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};

use crate::disk::copy_blocks;
use crate::error::Context;
use crate::{Error, Forgotten, Result};

/// How many copies a user has at most. The one that was not used for the longest time makes room.
const MAX: usize = 4;
/// Copies that no VM has started from for so long are removed.
const MAX_AGE: Duration = Duration::from_secs(30 * 86_400);
/// The name of a copy that is not finished.
const UNFINISHED: &str = "unfinished";
/// Whoever holds the lock on this file may change which copies there are. Nobody holds it for long.
const LOCK: &str = "lock";
/// Whoever holds the lock on this file may make a copy, which can take long, or forever if reading the image does.
const COPYING: &str = "copying";
/// How often somebody who waits for another copy looks whether it is done.
const PAUSE: Duration = Duration::from_millis(50);

/// A copy of an image. As long as this exists, nobody removes the copy.
#[derive(Debug)]
pub struct Base {
    pub(crate) path: PathBuf,
    _lock: File,
}

/// The copy of `image` for the VMs of `user`, made now unless there is one. `bases` is the directory of all of them, and
/// `size` is the size that the image was found to have. Whenever this has to wait, it asks `go_on` whether to.
pub fn get(bases: &Path, user: u32, image: &File, size: u64, go_on: &dyn Fn() -> io::Result<()>) -> Result<Base> {
    let dir = bases.join(user.to_string());
    let failed = || format!("look for a copy of the image in {}", dir.display());
    let changed = || Error::Invalid("the image was changed while it was copied".to_owned());
    let name = name(image, size)
        .context(|| "look at the image".to_owned())?
        .ok_or_else(changed)?;
    let path = dir.join(&name);
    if let Some(base) = find(&dir, &path).context(failed)? {
        return Ok(base);
    }
    // Only one at a time, and only those wait who need a new copy, too.
    let _copying = wait(&dir.join(COPYING), go_on).context(|| "wait for another copy of an image".to_owned())?;
    if let Some(base) = find(&dir, &path).context(failed)? {
        return Ok(base);
    }
    make_room(&dir).context(|| "remove old copies of images".to_owned())?;
    let unfinished = dir.join(UNFINISHED);
    let finish = || {
        copy(image, &unfinished, size, go_on).context(|| "copy the image".to_owned())?;
        // Otherwise the copy could be of something that never was one image.
        match self::name(image, size) {
            Ok(Some(now)) if now == name => {}
            _ => return Err(changed()),
        }
        let lock = lock(&dir).context(failed)?;
        // On the disk before anybody uses it, so that it is right after a power failure, too.
        fs::rename(&unfinished, &path)
            .and_then(|()| File::open(&dir)?.sync_all())
            .context(|| "keep the copy of the image".to_owned())?;
        Ok(lock)
    };
    let lock = finish().inspect_err(|_| {
        // It may be large, and what failed may be that the disk is full.
        let _ = fs::remove_file(&unfinished);
    })?;
    Ok(Base { path, _lock: lock })
}

/// The copy at `path` if there is one. It counts as used now.
fn find(dir: &Path, path: &Path) -> io::Result<Option<Base>> {
    let lock = lock(dir)?;
    match File::open(path) {
        Ok(file) => file.set_modified(SystemTime::now())?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    Ok(Some(Base {
        path: path.to_owned(),
        _lock: lock,
    }))
}

fn lock(dir: &Path) -> io::Result<File> {
    let lock = open(dir)?;
    lock.lock()?;
    Ok(lock)
}

/// Takes the lock on the file `path` as soon as nobody else has it.
fn wait(path: &Path, go_on: &dyn Fn() -> io::Result<()>) -> io::Result<File> {
    let file = open_lock(path)?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => go_on()?,
            Err(TryLockError::Error(e)) => return Err(e),
        }
        thread::sleep(PAUSE);
    }
}

/// Removes what nobody has used for a long time and what a crash has left half done, for all users.
pub fn remove_old(bases: &Path) -> io::Result<()> {
    let users = match fs::read_dir(bases) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    for user in users {
        let dir = user?.path();
        // While somebody makes a copy, the one that is not finished is theirs.
        match open_lock(&dir.join(COPYING))?.try_lock() {
            Ok(()) => remove_unfinished(&dir)?,
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) => return Err(e),
        }
        let lock = open(&dir)?;
        match lock.try_lock() {
            Ok(()) => {}
            // Somebody starts a VM. There will be another time.
            Err(TryLockError::WouldBlock) => continue,
            Err(TryLockError::Error(e)) => return Err(e),
        }
        for (used, path) in copies(&dir)? {
            if SystemTime::now().duration_since(used).unwrap_or_default() > MAX_AGE {
                fs::remove_file(path)?;
            }
        }
    }
    Ok(())
}

/// Removes all copies of `user` that are finished, for somebody who wants the space back. VMs that run have links to
/// theirs, and whoever is about to make one has the lock that this waits for.
pub fn forget(bases: &Path, user: u32, go_on: &dyn Fn() -> io::Result<()>) -> io::Result<Forgotten> {
    let dir = bases.join(user.to_string());
    let _lock = match wait(&dir.join(LOCK), go_on) {
        // This user never had one.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Forgotten::default()),
        other => other?,
    };
    let mut forgotten = Forgotten::default();
    for (_, path) in copies(&dir)? {
        let metadata = fs::symlink_metadata(&path)?;
        fs::remove_file(&path)?;
        forgotten.copies += 1;
        if metadata.nlink() == 1 {
            forgotten.freed += metadata.blocks() * 512;
        }
    }
    Ok(forgotten)
}

/// Makes the directory if there is none, and opens its lock.
fn open(dir: &Path) -> io::Result<File> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    open_lock(&dir.join(LOCK))
}

/// Locks are never removed: one on a file that is gone would lock nothing.
fn open_lock(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.write(true).create(true).truncate(false).mode(0o600).open(path)
}

/// The name of the copy of `image`, or nothing if it does not have this size.
fn name(image: &File, size: u64) -> io::Result<Option<String>> {
    let m = image.metadata()?;
    let (seconds, nanoseconds) = (m.ctime(), m.ctime_nsec());
    let name = || format!("{:x}-{:x}-{size:x}-{seconds:x}.{nanoseconds:x}", m.dev(), m.ino());
    Ok((m.len() == size).then(name))
}

/// The copies in a user's directory with the time of their last use, the oldest first.
fn copies(dir: &Path) -> io::Result<Vec<(SystemTime, PathBuf)>> {
    let mut copies = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if ![LOCK, COPYING, UNFINISHED].iter().any(|other| name == *other) {
            copies.push((entry.metadata()?.modified()?, entry.path()));
        }
    }
    copies.sort();
    Ok(copies)
}

/// Leaves room for one more copy. VMs that run have links to theirs and keep them.
fn make_room(dir: &Path) -> io::Result<()> {
    let _lock = lock(dir)?;
    remove_unfinished(dir)?;
    let copies = copies(dir)?;
    for (_, path) in copies.iter().take((copies.len() + 1).saturating_sub(MAX)) {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Removes the copy that somebody was making who was killed. Only for whoever has the lock [`COPYING`].
fn remove_unfinished(dir: &Path) -> io::Result<()> {
    match fs::remove_file(dir.join(UNFINISHED)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Makes `to`, a copy of `image` that nobody can write to.
fn copy(image: &File, to: &Path, size: u64, go_on: &dyn Fn() -> io::Result<()>) -> io::Result<()> {
    let copy = copy_blocks(image, to, size, go_on)?;
    // VMs run as users of their own and only read it.
    copy.set_permissions(fs::Permissions::from_mode(0o444))?;
    copy.sync_all()
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io::{Seek, SeekFrom, Write};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc::channel;

    use super::*;

    /// The same for an image of the size it has, however long it takes.
    fn get(bases: &Path, user: u32, image: &File) -> Result<Base> {
        let size = image.metadata().expect("metadata").len();
        super::get(bases, user, image, size, &|| Ok(()))
    }

    /// A directory that is gone after the test.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            static COUNT: AtomicU32 = AtomicU32::new(0);
            let number = COUNT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("moat-base-{}-{number}", std::process::id()));
            fs::create_dir_all(&dir).expect("create");
            Self(dir)
        }

        fn image(&self, name: &str, content: &str) -> File {
            let path = self.0.join(name);
            fs::write(&path, content).expect("write");
            File::open(path).expect("open")
        }

        fn bases(&self) -> PathBuf {
            self.0.join("bases")
        }

        /// How many files there are for the user 1, without the locks.
        fn count(&self) -> usize {
            fs::read_dir(self.bases().join("1")).expect("list").count() - 2
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn read(base: &Base) -> String {
        fs::read_to_string(&base.path).expect("read")
    }

    #[test]
    fn an_image_is_copied_once() {
        let dir = Dir::new();
        let image = dir.image("a", "first");
        let inode = |base: &Base| fs::metadata(&base.path).expect("metadata").ino();
        let base = get(&dir.bases(), 1, &image).expect("copy");
        assert_eq!(read(&base), "first");
        assert_eq!(fs::metadata(&base.path).expect("metadata").mode() & 0o777, 0o444);
        let first = inode(&base);
        drop(base);
        // Another descriptor of the same file.
        let again = get(&dir.bases(), 1, &File::open(dir.0.join("a")).expect("open")).expect("find");
        assert_eq!(inode(&again), first);
        drop(again);
        let other = get(&dir.bases(), 2, &image).expect("copy");
        assert_ne!(inode(&other), first, "users share a copy");
        for path in [dir.bases(), dir.bases().join("1")] {
            assert_eq!(fs::metadata(path).expect("metadata").mode() & 0o777, 0o700);
        }
    }

    /// Whoever changes an image gets what is in it now, also if they try to hide the change.
    #[test]
    fn a_changed_image_is_another_one() {
        let dir = Dir::new();
        let image = dir.image("a", "first");
        let modified = image.metadata().and_then(|m| m.modified()).expect("a time");
        assert_eq!(read(&get(&dir.bases(), 1, &image).expect("copy")), "first");
        thread::sleep(Duration::from_millis(20));
        let mut writer = File::options().write(true).open(dir.0.join("a")).expect("open");
        writer.write_all(b"other").expect("write");
        writer.set_modified(modified).expect("set the time");
        assert_eq!(read(&get(&dir.bases(), 1, &image).expect("copy")), "other");
    }

    #[test]
    fn a_user_has_so_many_copies() {
        let dir = Dir::new();
        let images: Vec<_> = (0..=MAX).map(|n| dir.image(&n.to_string(), &n.to_string())).collect();
        let use_it = |n: usize| {
            thread::sleep(Duration::from_millis(20));
            get(&dir.bases(), 1, &images[n]).expect("a copy").path.clone()
        };
        let paths: Vec<_> = (0..MAX).map(use_it).collect();
        // A VM has a link to its copy, and one that is not finished is left over.
        let link = dir.0.join("link");
        fs::hard_link(&paths[1], &link).expect("link");
        fs::write(dir.bases().join("1").join(UNFINISHED), "half").expect("write");
        // The first is the newest now, so the second has to go.
        use_it(0);
        use_it(MAX);
        assert_eq!(dir.count(), MAX);
        assert!(paths[0].exists() && !paths[1].exists());
        assert_eq!(fs::read_to_string(link).expect("the VM keeps it"), "1");
    }

    #[test]
    fn copies_nobody_uses_are_removed() {
        let dir = Dir::new();
        remove_old(&dir.bases()).expect("nothing to do");
        let (old, new) = (dir.image("old", "old"), dir.image("new", "new"));
        let base = get(&dir.bases(), 1, &old).expect("copy");
        let long_ago = SystemTime::now() - MAX_AGE - Duration::from_secs(60);
        File::open(&base.path)
            .and_then(|f| f.set_modified(long_ago))
            .expect("set the time");
        remove_old(&dir.bases()).expect("skip");
        assert!(base.path.exists(), "it is in use");
        drop(base);
        drop(get(&dir.bases(), 1, &new).expect("copy"));
        remove_old(&dir.bases()).expect("remove");
        assert_eq!(dir.count(), 1);
        assert_eq!(read(&get(&dir.bases(), 1, &new).expect("still there")), "new");
        // Of somebody who was killed while they made a copy.
        let unfinished = dir.bases().join("1").join(UNFINISHED);
        fs::write(&unfinished, "half").expect("write");
        remove_old(&dir.bases()).expect("remove");
        assert!(!unfinished.exists());
    }

    #[test]
    fn a_user_can_have_the_space_back() {
        let dir = Dir::new();
        let forget = |user| forget(&dir.bases(), user, &|| Ok(())).expect("forget");
        assert_eq!(forget(1), Forgotten::default());
        assert!(!dir.bases().exists(), "nothing is made for that");

        let images = ["a", "b"].map(|name| dir.image(name, &name.repeat(100_000)));
        let paths = images
            .each_ref()
            .map(|image| get(&dir.bases(), 1, image).expect("copy").path.clone());
        let others = get(&dir.bases(), 2, &images[0]).expect("copy").path.clone();
        // A VM runs from the first, and somebody makes another copy.
        let link = dir.0.join("link");
        fs::hard_link(&paths[0], &link).expect("link");
        fs::write(dir.bases().join("1").join(UNFINISHED), "half").expect("write");
        let blocks = fs::metadata(&paths[1]).expect("metadata").blocks();
        let want = Forgotten {
            copies: 2,
            freed: blocks * 512,
        };
        assert_eq!(forget(1), want);
        assert!(blocks > 0 && !paths[0].exists() && !paths[1].exists() && others.exists());
        assert_eq!(fs::read_to_string(link).expect("the VM keeps it"), "a".repeat(100_000));
        assert_eq!(dir.count(), 1, "the one that is not finished");
        assert_eq!(forget(1), Forgotten::default());
        assert_eq!(
            read(&get(&dir.bases(), 1, &images[0]).expect("again")),
            "a".repeat(100_000)
        );
    }

    /// Whoever has found a copy gets it, and whoever asks for the space waits only as long as they want.
    #[test]
    fn a_copy_that_was_just_found_stays_until_the_vm_has_it() {
        let dir = Dir::new();
        let base = get(&dir.bases(), 1, &dir.image("a", "a")).expect("copy");
        let enough = || Err(io::Error::other("enough"));
        let error = forget(&dir.bases(), 1, &enough).expect_err("somebody starts a VM");
        assert!(error.to_string().contains("enough"), "{error}");
        assert_eq!(read(&base), "a");
        drop(base);
        assert_eq!(forget(&dir.bases(), 1, &enough).expect("now").copies, 1);
    }

    /// Several VMs start at once, and the image is new for all of them.
    #[test]
    fn at_the_same_time() {
        let dir = Dir::new();
        let image = dir.image("a", &"content".repeat(100_000));
        let paths: Vec<_> = thread::scope(|s| {
            let get = || get(&dir.bases(), 1, &image).expect("a copy").path.clone();
            let threads: Vec<_> = (0..8).map(|_| s.spawn(get)).collect();
            threads.into_iter().map(|t| t.join().expect("no panic")).collect()
        });
        assert!(paths.iter().all(|path| *path == paths[0]));
        assert_eq!(dir.count(), 1);
        assert_eq!(fs::read_to_string(&paths[0]).expect("read"), "content".repeat(100_000));
    }

    /// The size was checked against a limit before, and that is the size the copy may have.
    #[test]
    fn an_image_that_grows_after_the_check_is_refused() {
        let dir = Dir::new();
        let image = dir.image("a", "content");
        let writer = File::options().write(true).open(dir.0.join("a")).expect("open");
        writer.set_len(1 << 30).expect("grow");
        super::get(&dir.bases(), 1, &image, 7, &|| Ok(())).expect_err("before");
        // While it is copied.
        let grow = || writer.set_len(2 << 30);
        super::get(&dir.bases(), 1, &image, 1 << 30, &grow).expect_err("meanwhile");
        assert_eq!(dir.count(), 0);
    }

    /// Reading an image can take forever. That holds up only who needs a new copy, and only as long as they want.
    #[test]
    fn a_copy_that_hangs_holds_up_nobody_else() {
        let dir = Dir::new();
        let [known, slow, new] = ["known", "slow", "new"].map(|name| dir.image(name, name));
        drop(get(&dir.bases(), 1, &known).expect("copy"));
        let ((hangs, hanging), (end, ended)) = (channel(), channel::<()>());
        thread::scope(|s| {
            let bases = dir.bases();
            let slow = s.spawn(move || {
                let hang = || {
                    hangs.send(()).expect("say");
                    let _ = ended.recv();
                    Err(io::Error::other("ended"))
                };
                super::get(&bases, 1, &slow, 4, &hang).map(drop)
            });
            hanging.recv().expect("it copies");
            drop(get(&dir.bases(), 1, &known).expect("it is there already"));
            remove_old(&dir.bases()).expect("clean up");
            assert!(dir.bases().join("1").join(UNFINISHED).exists(), "somebody works on it");
            let asked = Cell::new(0);
            let patience = || {
                asked.set(asked.get() + 1);
                if asked.get() < 3 {
                    Ok(())
                } else {
                    Err(io::Error::other("enough"))
                }
            };
            let error = super::get(&dir.bases(), 1, &new, 3, &patience).expect_err("it waits");
            assert!(error.to_string().contains("enough"), "{error}");
            drop(end);
            slow.join().expect("no panic").expect_err("it has ended");
        });
        drop(get(&dir.bases(), 1, &new).expect("nobody copies any more"));
        assert_eq!(dir.count(), 2);
    }

    /// Whoever has sent the file can move its position at any time.
    #[test]
    fn the_position_in_the_file_does_not_matter() {
        let dir = Dir::new();
        let content: String = (0..500_000).map(|n| format!("{n:07} ")).collect();
        let image = dir.image("a", &content);
        let same = image.try_clone().expect("clone");
        let moves = Cell::new(0);
        let go_on = || {
            moves.set(moves.get() + 1);
            (&same).seek(SeekFrom::Start(moves.get() * 12_345)).map(drop)
        };
        go_on().expect("seek");
        let base = super::get(&dir.bases(), 1, &image, content.len() as u64, &go_on).expect("copy");
        assert!(read(&base) == content);
    }

    #[test]
    fn a_failed_copy_leaves_nothing() {
        let dir = Dir::new();
        dir.image("a", "content");
        let write_only = File::options().write(true).open(dir.0.join("a")).expect("open");
        // Shared blocks need no reading, but the right to read.
        get(&dir.bases(), 1, &write_only).expect_err("it cannot be read");
        assert_eq!(dir.count(), 0);
    }

    #[test]
    fn a_copy_has_its_size_its_content_and_its_holes() {
        let dir = Dir::new();
        let (from, to) = (dir.0.join("from"), dir.0.join("to"));
        let mut file = File::create(&from).expect("create");
        file.write_all(b"start").expect("write");
        file.seek(SeekFrom::Start(50 << 20)).expect("seek");
        file.write_all(b"end").expect("write");
        let image = File::open(&from).expect("open");
        let whole = (50 << 20) + 3;
        // As it is; cut off, also in a hole; and with nothing after its end.
        for size in [whole, (50 << 20) + 1, 20 << 20, 3, 60 << 20] {
            copy_blocks(&image, &to, size, &|| Ok(())).expect("copy");
            let mut want = fs::read(&from).expect("read");
            want.resize(size as usize, 0);
            assert!(fs::read(&to).expect("read") == want, "{size}: the copy differs");
            let metadata = fs::metadata(&to).expect("metadata");
            assert!(metadata.blocks() * 512 < 1 << 20, "{size}: the holes take space");
            assert!(
                copy_blocks(&image, &to, size, &|| Ok(())).is_err(),
                "it overwrites a file"
            );
            fs::remove_file(&to).expect("remove");
        }
    }
}
