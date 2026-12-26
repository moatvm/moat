//! The files behind a VM's disks: the one it starts from, and an empty one for what it writes.

use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;

use crate::command;

/// Makes the new file `to` with `size` bytes from the start of `from`: shared blocks where the file system can do that,
/// otherwise only the parts that hold data. It asks `go_on` again and again, and ends with its error.
///
/// On macOS a clone has the mode of the original until somebody changes it, so there `to` has to be in a directory that
/// nobody else can enter.
///
/// Whoever has opened `from` may change it meanwhile, or be the one who says where its data is (FUSE). That may spoil the
/// copy, but the copy has its size, and this comes to an end if reading does. They share the file's position with us, so
/// nothing here relies on it.
pub fn copy_blocks(from: &File, to: &Path, size: u64, go_on: &dyn Fn() -> io::Result<()>) -> io::Result<File> {
    #[cfg(target_os = "macos")]
    if let Some(to) = clone_apfs(from, to, size)? {
        return Ok(to);
    }
    let to = File::options().write(true).create_new(true).mode(0o600).open(to)?;
    #[cfg(target_os = "linux")]
    if rustix::fs::ioctl_ficlone(&to, from).is_ok() {
        to.set_len(size)?;
        return Ok(to);
    }
    to.set_len(size)?;
    let mut buffer = vec![0; 1 << 20];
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
        at = start;
        while at < end {
            go_on()?;
            let most = usize::try_from(end - at).map_or(buffer.len(), |left| left.min(buffer.len()));
            let piece = &mut buffer[..most];
            from.read_exact_at(piece, at)?;
            to.write_all_at(piece, at)?;
            at += piece.len() as u64;
        }
    }
    Ok(to)
}

/// Copies `from` to the new file `to` with shared blocks. Returns nothing if the file system cannot do that.
#[cfg(target_os = "macos")]
fn clone_apfs(from: &File, to: &Path, size: u64) -> io::Result<Option<File>> {
    use std::fs::{Permissions, set_permissions};
    use std::os::unix::fs::PermissionsExt;

    use rustix::fs::{CWD, CloneFlags, fclonefileat};
    use rustix::io::Errno;

    match fclonefileat(from, CWD, to, CloneFlags::empty()) {
        Err(Errno::NOTSUP | Errno::XDEV) => return Ok(None),
        other => other?,
    }
    set_permissions(to, Permissions::from_mode(0o600))?;
    let to = File::options().write(true).open(to)?;
    to.set_len(size)?;
    Ok(Some(to))
}

/// Makes an empty ext4 file system in the new, sparse file `path`. That takes about 15 ms and 5 MB, whatever its size is.
pub fn make_scratch(mke2fs: &Path, path: &Path, size: u64) -> io::Result<()> {
    // Only the owner may read it, from the start: somebody who has opened it once can go on reading.
    let mut options = File::options();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .set_len(size)?;
    let mut command = Command::new(mke2fs);
    command
        .args(["-q", "-F", "-t", "ext4", "-b", "4096", "-m", "0", "-L", "moat"])
        // No journal: nobody reads this after a crash.
        .args(["-O", "^has_journal"])
        // The file is all zeros. Otherwise the guest's kernel would write zeros where there will be inodes.
        .args(["-E", "assume_storage_prezeroed=1,nodiscard"])
        .arg(path)
        .env_clear()
        // Its built-in settings instead of those of this machine.
        .env("MKE2FS_CONFIG", "/nonexistent");
    command::run(&mut command).map(drop)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn a_copied_disk_has_its_size_its_content_and_its_holes() {
        let dir = std::env::temp_dir().join(format!("moat-copy-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create");
        let (from, to) = (dir.join("from"), dir.join("to"));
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
            assert_eq!(metadata.mode() & 0o777, 0o600);
            assert!(
                copy_blocks(&image, &to, size, &|| Ok(())).is_err(),
                "it overwrites a file"
            );
            fs::remove_file(&to).expect("remove");
        }
        let write_only = File::options().write(true).open(&from).expect("open");
        assert!(copy_blocks(&write_only, &to, whole, &|| Ok(())).is_err());
        fs::remove_dir_all(&dir).expect("remove");
    }
}
