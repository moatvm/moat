//! The copy of the image that a VM boots from.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Makes the new file `to` with `size` bytes from the start of `from`: shared blocks where the file system can do that,
/// otherwise only the parts that hold data. Only the owner may read it, from the start: a VM will write to it, and
/// somebody who has opened it once can go on reading.
///
/// On macOS a clone has the mode of the original until somebody changes it, so there `to` has to be in a directory that
/// nobody else can enter.
///
/// Whoever has opened `from` may change it meanwhile, or be the one who says where its data is (FUSE). That may spoil the
/// copy, but the copy has its size, and this comes to an end if reading does.
pub fn copy_disk(from: &File, to: &Path, size: u64) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if clone_apfs(from, to, size)? {
        return Ok(());
    }
    let mut to = File::options().write(true).create_new(true).mode(0o600).open(to)?;
    #[cfg(target_os = "linux")]
    if rustix::fs::ioctl_ficlone(&to, from).is_ok() {
        return to.set_len(size);
    }
    to.set_len(size)?;
    let mut from = from;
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
        if io::copy(&mut from.take(end - start), &mut to)? != end - start {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        at = end;
    }
    Ok(())
}

/// Copies `from` to the new file `to` with shared blocks. Returns `false` if the file system cannot do that.
#[cfg(target_os = "macos")]
fn clone_apfs(from: &File, to: &Path, size: u64) -> io::Result<bool> {
    use std::fs::{Permissions, set_permissions};
    use std::os::unix::fs::PermissionsExt;

    use rustix::fs::{CWD, CloneFlags, fclonefileat};
    use rustix::io::Errno;

    match fclonefileat(from, CWD, to, CloneFlags::empty()) {
        Err(Errno::NOTSUP | Errno::XDEV) => return Ok(false),
        other => other?,
    }
    set_permissions(to, Permissions::from_mode(0o600))?;
    File::options().write(true).open(to)?.set_len(size)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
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
            copy_disk(&image, &to, size).expect("copy");
            let mut want = fs::read(&from).expect("read");
            want.resize(size as usize, 0);
            assert!(fs::read(&to).expect("read") == want, "{size}: the copy differs");
            let metadata = fs::metadata(&to).expect("metadata");
            assert!(metadata.blocks() * 512 < 1 << 20, "{size}: the holes take space");
            assert_eq!(metadata.mode() & 0o777, 0o600);
            assert!(copy_disk(&image, &to, size).is_err(), "it overwrites a file");
            fs::remove_file(&to).expect("remove");
        }
        let write_only = File::options().write(true).open(&from).expect("open");
        assert!(copy_disk(&write_only, &to, whole).is_err());
        fs::remove_dir_all(&dir).expect("remove");
    }
}
