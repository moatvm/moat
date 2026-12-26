//! Copies of images that VMs read and nobody writes. All VMs of a user that start from the same image share one, so only
//! the first of them has to wait for it.
//!
//! They are at `<dir>/bases/<user>/`. A copy is named after what the kernel says about the image's file: its device,
//! inode, size, and the time of its last change, which nobody can set. So whoever has the image open gets the copy of
//! exactly this file, and there is no name or number that could be wrong or made up. Users do not share copies: one who
//! puts something odd there, for example with a file system of their own, does so only for themselves.

use std::fs::{self, DirBuilder, File, TryLockError};
use std::io::{self, Seek, SeekFrom};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::error::Context;
use crate::{Error, Result};

/// How many copies a user has at most. The one that was not used for the longest time makes room.
const MAX: usize = 4;
/// Copies that no VM has started from for so long are removed.
const MAX_AGE: Duration = Duration::from_secs(30 * 86_400);
/// The name of a copy that is not finished.
const UNFINISHED: &str = "unfinished";
/// Whoever holds the lock on this file may change the directory it is in.
const LOCK: &str = "lock";

/// A copy of an image. As long as this exists, nobody removes the copy.
#[derive(Debug)]
pub struct Base {
    pub(crate) path: PathBuf,
    _lock: File,
}

/// The copy of `image` for the VMs of `user`, made now unless there is one. `bases` is the directory of all of them.
pub fn get(bases: &Path, user: u32, image: &File) -> Result<Base> {
    let dir = bases.join(user.to_string());
    let lock = open(&dir).and_then(|lock| lock.lock().map(|()| lock));
    let lock = lock.context(|| format!("lock {}", dir.display()))?;
    let name = name(image).context(|| "look at the image".to_owned())?;
    let path = dir.join(&name);
    // The time of the last change says when it was used last.
    let used = |file: File| file.set_modified(SystemTime::now());
    match File::open(&path) {
        Ok(file) => used(file).context(|| format!("use {}", path.display()))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            make_room(&dir).context(|| "remove old copies of images".to_owned())?;
            copy(image, &dir, &path).context(|| "copy the image".to_owned())?;
            // Otherwise the copy could be of something that never was one image.
            if self::name(image).ok().as_ref() != Some(&name) {
                let _ = fs::remove_file(&path);
                return Err(Error::Invalid("the image was changed while it was copied".to_owned()));
            }
        }
        Err(e) => return Err(e).context(|| format!("open {}", path.display())),
    }
    Ok(Base { path, _lock: lock })
}

/// Removes what nobody has used for a long time, for all users.
pub fn remove_old(bases: &Path) -> io::Result<()> {
    let users = match fs::read_dir(bases) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    for user in users {
        let dir = user?.path();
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

/// Makes the directory if there is none, and opens its lock.
fn open(dir: &Path) -> io::Result<File> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let mut options = File::options();
    let options = options.write(true).create(true).truncate(false).mode(0o600);
    options.open(dir.join(LOCK))
}

fn name(image: &File) -> io::Result<String> {
    let m = image.metadata()?;
    let (seconds, nanoseconds) = (m.ctime(), m.ctime_nsec());
    Ok(format!(
        "{:x}-{:x}-{:x}-{seconds:x}.{nanoseconds:x}",
        m.dev(),
        m.ino(),
        m.len()
    ))
}

/// The copies in a user's directory with the time of their last use, the oldest first.
fn copies(dir: &Path) -> io::Result<Vec<(SystemTime, PathBuf)>> {
    let mut copies = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() != LOCK {
            copies.push((entry.metadata()?.modified()?, entry.path()));
        }
    }
    copies.sort();
    Ok(copies)
}

/// Leaves room for one more copy. VMs that run have links to theirs and keep them.
fn make_room(dir: &Path) -> io::Result<()> {
    // Of somebody who was killed. Nobody else works on one now.
    match fs::remove_file(dir.join(UNFINISHED)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let copies = copies(dir)?;
    for (_, path) in copies.iter().take((copies.len() + 1).saturating_sub(MAX)) {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Makes `path`, a copy of `image` that nobody can write to. It gets its name only when it is whole and on the disk, so
/// that it is right after a power failure, too.
fn copy(image: &File, dir: &Path, path: &Path) -> io::Result<()> {
    let unfinished = dir.join(UNFINISHED);
    let finish = || {
        let copy = copy_blocks(image, &unfinished, image.metadata()?.len())?;
        // VMs run as users of their own and only read it.
        copy.set_permissions(fs::Permissions::from_mode(0o444))?;
        copy.sync_all()?;
        fs::rename(&unfinished, path)?;
        File::open(dir)?.sync_all()
    };
    finish().inspect_err(|_| {
        // It may be large, and what failed may be that the disk is full.
        let _ = fs::remove_file(&unfinished);
    })
}

/// Makes the new file `to` with `size` bytes from the start of `from`: shared blocks where the file system can do that,
/// otherwise only the parts that hold data.
///
/// Whoever has opened `from` may change it meanwhile, or be the one who says where its data is (FUSE). That may spoil the
/// copy, but the copy has its size, and this comes to an end if reading does.
fn copy_blocks(mut from: &File, to: &Path, size: u64) -> io::Result<File> {
    let mut to = File::options().write(true).create_new(true).mode(0o600).open(to)?;
    if rustix::fs::ioctl_ficlone(&to, from).is_ok() {
        to.set_len(size)?;
        return Ok(to);
    }
    to.set_len(size)?;
    let mut at = 0;
    while at < size {
        let start = match rustix::fs::seek(from, rustix::fs::SeekFrom::Data(at)) {
            Ok(start) => start,
            Err(rustix::io::Errno::NXIO) => break, // only a hole is left
            Err(e) => return Err(e.into()),
        };
        if start >= size {
            break;
        }
        let end = rustix::fs::seek(from, rustix::fs::SeekFrom::Hole(start))?.min(size);
        if start < at || end <= start {
            return Err(io::Error::other("the file does not say where its data is"));
        }
        from.seek(SeekFrom::Start(start))?;
        to.seek(SeekFrom::Start(start))?;
        if io::copy(&mut io::Read::take(from, end - start), &mut to)? != end - start {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        at = end;
    }
    Ok(to)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;

    use super::*;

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

        /// How many files there are for the user 1, without the lock.
        fn count(&self) -> usize {
            fs::read_dir(self.bases().join("1")).expect("list").count() - 1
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
            copy_blocks(&image, &to, size).expect("copy");
            let mut want = fs::read(&from).expect("read");
            want.resize(size as usize, 0);
            assert!(fs::read(&to).expect("read") == want, "{size}: the copy differs");
            let metadata = fs::metadata(&to).expect("metadata");
            assert!(metadata.blocks() * 512 < 1 << 20, "{size}: the holes take space");
            assert!(copy_blocks(&image, &to, size).is_err(), "it overwrites a file");
            fs::remove_file(&to).expect("remove");
        }
    }
}
