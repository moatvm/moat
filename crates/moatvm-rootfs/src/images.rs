//! The images that a store has: which ones there are, who uses them, and how they go.
//!
//! Whoever uses an image has a shared lock on the file `lock` next to it. Whoever removes one needs the exclusive lock and
//! does not wait for it. The kernel gives a lock back when its process ends, however that happens.

use std::collections::BTreeSet;
use std::fs::{self, File, TryLockError};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::Context;
use crate::{Digest, Reference, Result};

/// So many images stay without anybody using them. Each build of an image of one's own makes a new one.
const MAX: usize = 8;
/// Images that nobody has used for so long are removed, as `moat-vmd` does with its copies.
const MAX_AGE: Duration = Duration::from_secs(30 * 86_400);

/// The file system in the directory of an image.
pub(crate) const ROOTFS: &str = "rootfs.ext4";
/// What the image is, next to it.
pub(crate) const INFO: &str = "image.json";
/// Who has used it last, and when. This is not the time of the file system's last change: setting that would make
/// `moat-vmd` take it for another image.
const USED: &str = "used.json";
/// Whoever holds the lock on this file of the store may change which images there are. Nobody holds it for long. In the
/// directory of an image it is the one that says whether somebody uses the image. That is not the file system itself:
/// nobody can write to that, and on NFS an exclusive lock needs a file that is open for writing.
const LOCK: &str = "lock";

/// The images in the directory of a [`crate::Store`]. For this it needs none of what it makes images with.
#[derive(Clone, Debug)]
pub struct Images {
    dir: PathBuf,
}

/// An image that a store has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    /// What the image was called when it was last used, if that is known. The user has typed this.
    pub reference: Option<String>,
    /// The digest of the manifest or index that the reference pointed to. A damaged image has none.
    pub digest: Option<Digest>,
    /// How much of the disk it takes. If something shares blocks with it, removing it frees less.
    pub size: u64,
    /// When it was last used, or made if that is not known.
    pub used: SystemTime,
    /// Whether somebody uses it now.
    pub in_use: bool,
    path: PathBuf,
}

/// What became of the images.
#[derive(Debug, Default)]
pub struct Removed {
    pub removed: Vec<Stored>,
    /// How many are still there because somebody uses them.
    pub in_use: usize,
    /// What could not be removed, and why.
    pub failed: Vec<crate::Error>,
}

#[derive(Serialize, Deserialize)]
struct Used {
    reference: String,
    /// Since 1970.
    seconds: u64,
}

/// The part of [`INFO`] that matters here.
#[derive(Deserialize)]
struct Info {
    digest: Digest,
}

impl Images {
    /// Those of the store in `dir`, which does not have to exist.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The directory of the image with this key.
    pub(crate) fn path(&self, key: &Digest) -> PathBuf {
        self.dir.join("images").join(key.hex())
    }

    /// Where things are until they are finished, and until they are gone.
    pub(crate) fn tmp(&self) -> PathBuf {
        self.dir.join("tmp")
    }

    /// Takes the lock that whoever changes which images there are has to have. It fails with `NotFound` if there is no
    /// store.
    pub(crate) fn lock(&self) -> io::Result<Lock> {
        let lock = Lock(open_lock(&self.dir)?);
        lock.0.lock()?;
        Ok(lock)
    }

    /// All images, those in use first and then the ones used last.
    pub fn list(&self) -> Result<Vec<Stored>> {
        let what = || format!("look for images in {}", self.dir.display());
        let _lock = match self.lock() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            other => other.context(what)?,
        };
        let mut images: Vec<_> = self.look()?.into_iter().map(|(image, _)| image).collect();
        images.sort_by(|a, b| (b.in_use, b.used, &b.path).cmp(&(a.in_use, a.used, &a.path)));
        Ok(images)
    }

    /// Removes all images that nobody uses.
    pub fn prune(&self) -> Result<Removed> {
        self.remove(|images| (0..images.len()).filter(|&i| !images[i].in_use).collect())
    }

    /// Removes images that were not used for a long time, and those beyond a number of them.
    pub fn remove_old(&self) -> Result<Removed> {
        self.remove(|images| old(images, SystemTime::now()))
    }

    /// Remembers that somebody uses the image at `path` now. They have to hold it.
    pub(crate) fn mark(&self, path: &Path, reference: &Reference) -> io::Result<()> {
        let reference = match reference {
            // It was meant from the directory of whoever has typed it.
            Reference::Layout(layout) => Reference::Layout(std::path::absolute(layout)?),
            other => other.clone(),
        };
        let used = Used {
            reference: reference.to_string(),
            seconds: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_secs(),
        };
        let new = tempfile::NamedTempFile::new_in(self.tmp())?;
        serde_json::to_writer(&new, &used)?;
        new.persist(path.join(USED))?;
        Ok(())
    }

    /// Everything that looks like an image. As long as somebody has the file that comes with one that is not in use, nobody
    /// can begin to use it. Only for whoever has the [`Images::lock`]: another one would take the image for one in use.
    fn look(&self) -> Result<Vec<(Stored, Lock)>> {
        let dir = self.dir.join("images");
        let what = || format!("look for images in {}", dir.display());
        let entries = match fs::read_dir(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            other => other.context(what)?,
        };
        let mut images = Vec::new();
        for entry in entries {
            let entry = entry.context(what)?;
            let is_key = entry.file_name().to_str().is_some_and(Digest::is_hex);
            // Not what a link leads to.
            if is_key && entry.file_type().context(what)?.is_dir() {
                let path = entry.path();
                images.push(look_at(&path).context(|| format!("look at the image {}", path.display()))?);
            }
        }
        Ok(images)
    }

    fn remove(&self, which: impl FnOnce(&[Stored]) -> BTreeSet<usize>) -> Result<Removed> {
        let what = || format!("remove images in {}", self.dir.display());
        let lock = match self.lock() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Removed::default()),
            other => other.context(what)?,
        };
        let (images, held): (Vec<_>, Vec<_>) = self.look()?.into_iter().unzip();
        let which = which(&images);
        let mut result = Removed {
            in_use: images.iter().filter(|image| image.in_use).count(),
            ..Removed::default()
        };
        if which.is_empty() {
            return Ok(result);
        }

        // First they move, so that the store never has a part of an image. That takes no time.
        fs::create_dir_all(self.tmp()).context(what)?;
        let away = tempfile::Builder::new()
            .prefix("removed")
            .tempdir_in(self.tmp())
            .context(what)?;
        let mut moved = Vec::new();
        for (number, image) in images.into_iter().enumerate() {
            if !which.contains(&number) {
                continue;
            }
            let to = away.path().join(number.to_string());
            match fs::rename(&image.path, &to).context(|| format!("remove {}", image.path.display())) {
                Ok(()) => moved.push((image, to)),
                Err(e) => result.failed.push(e),
            }
        }
        // Whoever waits for one of them sees now that it is not there any more.
        drop((held, lock));
        for (image, path) in moved {
            match fs::remove_dir_all(&path).context(|| format!("remove {}", path.display())) {
                Ok(()) => result.removed.push(image),
                Err(e) => result.failed.push(e),
            }
        }
        Ok(result)
    }
}

/// A file with a lock on it, or without one if somebody else has it. Closing the file is not enough to give the lock back:
/// a program that another thread starts has the file as well until it runs, and the next one would find the lock taken.
#[derive(Debug)]
pub(crate) struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Opens the lock in the directory `dir`, and makes it if there is none. It fails with `NotFound` if there is no
/// directory.
fn open_lock(dir: &Path) -> io::Result<File> {
    let mut options = File::options();
    let options = options.read(true).write(true).create(true).truncate(false);
    options.open(dir.join(LOCK))
}

/// Holds the image in the directory `dir`, so that nobody removes it until the lock is dropped. If there is none, this
/// fails with `NotFound`.
pub(crate) fn hold(dir: &Path) -> io::Result<Lock> {
    loop {
        let lock = Lock(open_lock(dir)?);
        // Whoever has the exclusive lock removes the image or only looks whether somebody uses it.
        lock.0.lock_shared()?;
        // Between the two, the image can have been removed and made again.
        let ours = lock.0.metadata()?;
        match fs::metadata(dir.join(LOCK)) {
            Ok(there) if (ours.dev(), ours.ino()) == (there.dev(), there.ino()) => return Ok(lock),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
}

/// The image in the directory `path`, with the lock on it if nobody else has it.
fn look_at(path: &Path) -> io::Result<(Stored, Lock)> {
    let lock = Lock(open_lock(path)?);
    let in_use = match lock.0.try_lock() {
        Ok(()) => false,
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(e)) => return Err(e),
    };
    // A damaged image can be without it.
    let size = fs::symlink_metadata(path.join(ROOTFS)).map_or(0, |m| m.blocks() * 512);
    let made = match fs::metadata(path.join(INFO)) {
        Ok(info) => info.modified()?,
        Err(_) => fs::metadata(path)?.modified()?,
    };
    let used: Option<Used> = read(&path.join(USED));
    let at = |used: &Used| UNIX_EPOCH.checked_add(Duration::from_secs(used.seconds));
    let image = Stored {
        digest: read(&path.join(INFO)).map(|Info { digest }| digest),
        size,
        used: used.as_ref().and_then(at).unwrap_or(made),
        reference: used.map(|used| used.reference),
        in_use,
        path: path.to_owned(),
    };
    Ok((image, lock))
}

/// What the file says, if it is there and whole.
fn read<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

/// Which of the images go by themselves: those that were not used for [`MAX_AGE`], and then the ones not used for the
/// longest time as long as there are more than [`MAX`].
fn old(images: &[Stored], now: SystemTime) -> BTreeSet<usize> {
    let mut unused: Vec<_> = (0..images.len()).filter(|&i| !images[i].in_use).collect();
    unused.sort_by_key(|&i| images[i].used);
    // A time in the future is no age.
    let is_old = |i: usize| now.duration_since(images[i].used).unwrap_or_default() > MAX_AGE;
    let too_many = images.len().saturating_sub(MAX);
    let old = unused.iter().enumerate();
    old.filter(|&(place, &i)| place < too_many || is_old(i))
        .map(|(_, &i)| i)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::mpsc::channel;
    use std::thread;

    use super::*;

    const DAY: u64 = 86_400;

    /// The directory of a store, with images that are only as good as they have to be here.
    struct Dir(tempfile::TempDir);

    impl Dir {
        fn new() -> Self {
            let dir = Self(tempfile::tempdir().expect("temporary directory"));
            for name in ["images", "tmp"] {
                fs::create_dir(dir.0.path().join(name)).expect("create");
            }
            dir
        }

        fn images(&self) -> Images {
            Images::new(self.0.path())
        }

        /// An image that was used so many days ago. Returns its directory.
        fn add(&self, name: &str, days: u64) -> PathBuf {
            let path = self.images().path(&Digest::of(name.as_bytes()));
            fs::create_dir(&path).expect("create");
            fs::write(path.join(ROOTFS), vec![b'x'; 10_000]).expect("write");
            let info = format!(r#"{{"digest":"{}","size":10000}}"#, Digest::of(b"digest"));
            fs::write(path.join(INFO), info).expect("write");
            let seconds = SystemTime::now().duration_since(UNIX_EPOCH).expect("now").as_secs() - days * DAY - 60;
            let used = format!(r#"{{"reference":"{name}","seconds":{seconds}}}"#);
            fs::write(path.join(USED), used).expect("write");
            path
        }

        fn names(&self) -> Vec<String> {
            let name = |image: Stored| image.reference.unwrap_or_else(|| "?".to_owned());
            self.images().list().expect("list").into_iter().map(name).collect()
        }

        fn is_tidy(&self) -> bool {
            fs::read_dir(self.0.path().join("tmp")).expect("list").next().is_none()
        }
    }

    #[test]
    fn a_store_that_does_not_exist_has_no_images() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let images = Images::new(dir.path().join("store"));
        assert_eq!(images.list().expect("list"), []);
        assert_eq!(images.prune().expect("prune").removed, []);
        assert!(!dir.path().join("store").exists(), "looking makes nothing");
    }

    #[test]
    fn what_is_in_use_stays() {
        let dir = Dir::new();
        let (old, used) = (dir.add("old", 3), dir.add("used", 90));
        dir.add("new", 0);
        let held = hold(&used).expect("hold");
        let also = hold(&used).expect("somebody else");
        assert_eq!(dir.names(), ["used", "new", "old"]);
        let list = dir.images().list().expect("list");
        assert_eq!(list.iter().map(|i| i.in_use).collect::<Vec<_>>(), [true, false, false]);
        assert!(list.iter().all(|i| i.size >= 10_000 && i.digest.is_some()), "{list:?}");

        drop(also);
        let removed = dir.images().prune().expect("prune");
        assert_eq!((removed.removed.len(), removed.in_use, removed.failed.len()), (2, 1, 0));
        assert!(!old.exists() && used.exists() && dir.is_tidy());
        // An older version of Moat has made images without a lock. This one counts as removable, too.
        let without = dir.add("without", 1);
        assert!(!without.join(LOCK).exists());
        assert_eq!(dir.images().prune().expect("prune").removed.len(), 1);
        assert_eq!(dir.images().remove_old().expect("remove").removed, []);

        drop(held);
        assert_eq!(dir.images().remove_old().expect("remove").removed.len(), 1);
        assert_eq!(dir.names(), [""; 0]);
    }

    /// Each case is the days since each image was used, `true` for those in use, and which ones stay.
    #[test]
    fn old_ones_go_by_themselves() {
        let image = |&(days, in_use): &(u64, bool)| Stored {
            reference: None,
            digest: None,
            size: 0,
            used: UNIX_EPOCH + Duration::from_secs((100 - days) * DAY),
            in_use,
            path: PathBuf::new(),
        };
        let now = UNIX_EPOCH + Duration::from_secs(100 * DAY);
        let unused = |days: &[u64]| days.iter().map(|&days| (days, false)).collect::<Vec<_>>();
        for (what, images, want) in [
            ("none", vec![], &[][..]),
            ("the limit of the age", unused(&[31, 30, 0]), &[0]),
            ("as many as there can be", unused(&[8, 7, 6, 5, 4, 3, 2, 1]), &[]),
            ("two more", unused(&[1, 9, 2, 3, 4, 5, 6, 7, 8, 0]), &[1, 8]),
            ("both rules", unused(&[40, 9, 2, 3, 4, 5, 6, 7, 8, 0]), &[0, 1]),
            (
                "one in use counts, but does not go",
                [vec![(50, true)], unused(&[8, 7, 6, 5, 4, 3, 2, 1])].concat(),
                &[1],
            ),
            ("more in use than there can be", vec![(1, true); 12], &[]),
            (
                "the new one is in use, too",
                [vec![(0, true); 8], unused(&[0])].concat(),
                &[8],
            ),
        ] {
            let images: Vec<_> = images.iter().map(image).collect();
            let got: Vec<_> = old(&images, now).into_iter().collect();
            assert_eq!(got, want, "{what}");
        }
        // The clock was wrong once.
        let mut early = image(&(0, false));
        early.used = now + Duration::from_secs(1000 * DAY);
        assert!(old(&[early], now).is_empty());
    }

    /// Then the time counts at which the image was made.
    #[test]
    fn a_broken_note_of_the_last_use_does_no_harm() {
        let dir = Dir::new();
        for content in ["", "{", r#"{"reference":"x","seconds":-1}"#, r#"{"reference":"x"}"#] {
            let path = dir.add("x", 90);
            fs::write(path.join(USED), content).expect("write");
            let list = dir.images().list().expect("list");
            assert_eq!(list[0].reference, None, "{content}");
            assert!(list[0].used.elapsed().expect("a time") < Duration::from_secs(DAY));
            fs::remove_dir_all(path).expect("remove");
        }
        // Too far away for a time.
        let path = dir.add("x", 0);
        let far = format!(r#"{{"reference":"x","seconds":{}}}"#, u64::MAX);
        fs::write(path.join(USED), far).expect("write");
        assert!(dir.images().list().expect("list")[0].used <= SystemTime::now());
    }

    #[test]
    fn damaged_images_can_be_removed() {
        let dir = Dir::new();
        fs::remove_file(dir.add("no file system", 1).join(ROOTFS)).expect("remove");
        fs::write(dir.add("no description", 2).join(INFO), "").expect("write");
        fs::create_dir(dir.images().path(&Digest::of(b"empty"))).expect("create");
        let list = dir.images().list().expect("list");
        assert_eq!(list.iter().filter(|image| image.digest.is_none()).count(), 2);
        assert_eq!(dir.images().prune().expect("prune").removed.len(), 3);
        assert!(dir.is_tidy());
    }

    /// Whoever has put them there did not mean them to go with the images.
    #[test]
    fn nothing_else_is_removed() {
        let dir = Dir::new();
        let images = dir.0.path().join("images");
        let elsewhere = dir.0.path().join("elsewhere");
        fs::create_dir(&elsewhere).expect("create");
        fs::write(elsewhere.join(ROOTFS), "mine").expect("write");
        symlink(&elsewhere, images.join(Digest::of(b"link").hex())).expect("link");
        fs::write(images.join(Digest::of(b"file").hex()), "a file").expect("write");
        for name in ["notes", "0123", &Digest::of(b"x").hex().to_uppercase()] {
            fs::create_dir(images.join(name)).expect("create");
        }
        // In an image a link goes, but not what it leads to.
        symlink(&elsewhere, dir.add("image", 0).join("link")).expect("link");
        assert_eq!(dir.names(), ["image"]);
        assert_eq!(dir.images().prune().expect("prune").removed.len(), 1);
        assert_eq!(fs::read_dir(&images).expect("list").count(), 5);
        assert_eq!(fs::read_to_string(elsewhere.join(ROOTFS)).expect("read"), "mine");
    }

    /// Whoever finds an image that is just being removed does not get one that is gone.
    #[test]
    fn an_image_that_goes_meanwhile_is_not_held() {
        let dir = Dir::new();
        let path = dir.add("image", 0);
        for again in [false, true] {
            let remover = open_lock(&path).expect("open");
            remover.lock().expect("lock");
            let inode = remover.metadata().expect("metadata").ino();
            let (started, start) = channel();
            let finder = thread::spawn({
                let path = path.clone();
                move || {
                    started.send(()).expect("say");
                    hold(&path).and_then(|lock| lock.0.metadata()).map(|m| m.ino())
                }
            });
            start.recv().expect("it starts");
            // It waits for the lock now, most of the time.
            thread::sleep(Duration::from_millis(50));
            fs::rename(&path, dir.0.path().join("gone")).expect("move");
            if again {
                dir.add("image", 0);
            }
            drop(remover);
            match finder.join().expect("no panic") {
                Ok(found) => assert!(again && found != inode),
                Err(e) => assert!(!again && e.kind() == io::ErrorKind::NotFound, "{e}"),
            }
            fs::remove_dir_all(dir.0.path().join("gone")).expect("remove");
            if !again {
                dir.add("image", 0);
            }
        }
    }

    /// If two of them look at the same time, neither takes the other for somebody who uses an image.
    #[test]
    fn looking_is_not_using() {
        let dir = Dir::new();
        for name in ["a", "b", "c"] {
            dir.add(name, 0);
        }
        thread::scope(|s| {
            // A program that starts has all open files for a moment, and with them their locks.
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..200 {
                        assert!(Command::new("true").status().expect("true").success());
                    }
                });
            }
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..100 {
                        assert!(dir.images().list().expect("list").iter().all(|image| !image.in_use));
                    }
                });
            }
        });
    }
}
