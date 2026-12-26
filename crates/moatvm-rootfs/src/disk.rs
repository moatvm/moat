//! Making the file system and copying it.

use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::Context;
use crate::{Error, Result};

/// As much of what mke2fs says goes into an error.
const MAX_MESSAGE: u64 = 1000;
/// Making a file system may take this long. The largest that is allowed takes minutes. But for every file, mke2fs reads
/// the directory from its start, so with some hundred thousand files in one directory it would be busy for days.
const MAX_TIME: Duration = Duration::from_secs(3600);

/// Makes a sparse file of `size` bytes at `dst` with an ext4 file system. What is in it comes from `archive`, which
/// writes a tar archive for `mke2fs` to its argument. `seed` is 32 hex digits and decides about the UUID, so that the
/// same image gives the same file system.
pub fn make_ext4(
    mke2fs: &Path,
    dst: &Path,
    size: u64,
    inodes: u64,
    seed: &str,
    archive: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let what = || format!("make a file system at {}", dst.display());
    File::create_new(dst).and_then(|f| f.set_len(size)).context(what)?;
    let uuid = format!(
        "{}-{}-4{}-8{}-{}",
        &seed[..8],
        &seed[8..12],
        &seed[13..16],
        &seed[17..20],
        &seed[20..32]
    );
    // A file and not a pipe: nobody would empty the pipe as long as the archive is written.
    let mut messages = tempfile::tempfile().context(what)?;
    let mut child = Command::new(mke2fs)
        // No journal: the file system does not outlive the session. No reserved blocks: the free space is the agent's.
        .args([
            "-q",
            "-F",
            "-t",
            "ext4",
            "-b",
            "4096",
            "-m",
            "0",
            "-O",
            "^has_journal",
            "-L",
            "moat",
        ])
        .args(["-N", &inodes.to_string(), "-U", &uuid])
        .args(["-E", &format!("hash_seed={uuid},lazy_itable_init=1,nodiscard")])
        .args(["-d", "-"])
        .arg(dst)
        // Its built-in settings instead of those in /etc/mke2fs.conf, so that every host makes the same.
        .env_clear()
        .env("MKE2FS_CONFIG", "/nonexistent")
        .env("E2FSPROGS_FAKE_TIME", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(messages.try_clone().context(what)?)
        .spawn()
        .context(|| format!("run {}", mke2fs.display()))?;
    let written = match child.stdin.take() {
        Some(stdin) => {
            let until = Instant::now() + MAX_TIME;
            archive(&mut BufWriter::with_capacity(1 << 20, Deadline { out: stdin, until }))
        }
        None => Ok(()),
    };
    // If mke2fs has given up, its message says why, and not that the pipe is broken.
    let gave_up = matches!(&written, Err(Error::Io { source, .. }) if source.kind() == io::ErrorKind::BrokenPipe);
    if written.is_err() && !gave_up {
        let _ = child.kill();
    }
    let status = child.wait().context(what)?;
    if !gave_up {
        written?;
    }
    if gave_up || !status.success() {
        let mut message = Vec::new();
        messages
            .rewind()
            .and_then(|()| messages.take(MAX_MESSAGE).read_to_end(&mut message))
            .context(what)?;
        return Err(io::Error::other(format!(
            "mke2fs failed: {} ({status})",
            printable(&message)
        )))
        .context(what);
    }
    Ok(())
}

/// Fails when the time is over. mke2fs takes the archive only as fast as it works, so that is soon enough.
struct Deadline<W> {
    out: W,
    until: Instant,
}

impl<W: Write> Write for Deadline<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if Instant::now() >= self.until {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "it takes too long"));
        }
        self.out.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// A message with names from the image in it, without what a terminal takes for commands.
fn printable(message: &[u8]) -> String {
    let message = String::from_utf8_lossy(message);
    message.trim().replace(|c: char| c.is_control(), " ")
}

/// Copies the file `src` to the new file `dst`: shared blocks where the file system can do that, otherwise only the
/// parts that hold data. Only the owner may read the copy, from the start: a VM will write to it, and somebody who has
/// opened it once can go on reading.
pub fn clone_file(src: &Path, dst: &Path) -> io::Result<()> {
    let from = File::open(src)?;
    #[cfg(target_os = "macos")]
    if clone_apfs(&from, dst)? {
        return Ok(());
    }
    let to = File::options().write(true).create_new(true).mode(0o600).open(dst)?;
    #[cfg(target_os = "linux")]
    if rustix::fs::ioctl_ficlone(&to, &from).is_ok() {
        return Ok(());
    }
    let copied = copy_sparse(from, &to);
    if copied.is_err() {
        let _ = fs::remove_file(dst);
    }
    copied
}

/// Copies `from` to the new file `dst` with shared blocks. Returns `false` if the file system cannot do that.
///
/// A clone has the mode of the original until somebody changes it. So it is made in a directory that nobody else can
/// enter, and gets its name when only the owner can read it.
#[cfg(target_os = "macos")]
fn clone_apfs(from: &File, dst: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;

    use rustix::fs::{CWD, CloneFlags, RenameFlags, fclonefileat, renameat_with};
    use rustix::io::Errno;

    let parent = dst.parent().filter(|dir| !dir.as_os_str().is_empty());
    let private = tempfile::tempdir_in(parent.unwrap_or(Path::new(".")))?;
    let clone = private.path().join("clone");
    match fclonefileat(from, CWD, &clone, CloneFlags::empty()) {
        Err(Errno::NOTSUP | Errno::XDEV) => return Ok(false),
        other => other?,
    }
    fs::set_permissions(&clone, fs::Permissions::from_mode(0o600))?;
    renameat_with(CWD, &clone, CWD, dst, RenameFlags::NOREPLACE)?;
    Ok(true)
}

fn copy_sparse(mut from: File, mut to: &File) -> io::Result<()> {
    let size = from.metadata()?.len();
    to.set_len(size)?;
    let mut at = 0;
    while at < size {
        let start = match rustix::fs::seek(&from, rustix::fs::SeekFrom::Data(at)) {
            Ok(start) => start,
            Err(rustix::io::Errno::NXIO) => break, // only a hole is left
            Err(e) => return Err(e.into()),
        };
        at = rustix::fs::seek(&from, rustix::fs::SeekFrom::Hole(start))?;
        from.seek(SeekFrom::Start(start))?;
        to.seek(SeekFrom::Start(start))?;
        if io::copy(&mut (&from).take(at - start), &mut to)? != at - start {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn messages_do_not_command_the_terminal() {
        let message = b"mke2fs: while writing \"\x1b]52;c;cm0=\x07\xc2\x9b\n\xff\"\n";
        assert_eq!(printable(message), "mke2fs: while writing \" ]52;c;cm0=   \u{fffd}\"");
    }

    #[test]
    fn time_is_bounded() {
        let now = Instant::now();
        let write = |until| Deadline { out: Vec::new(), until }.write_all(b"x");
        assert!(write(now + MAX_TIME).is_ok());
        assert!(write(now).is_err());
    }

    #[test]
    fn a_failed_mke2fs_is_noticed() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let make = |name: &str, program: &str, archive: fn(&mut dyn Write) -> Result<()>| {
            make_ext4(
                Path::new(program),
                &dir.path().join(name),
                1 << 20,
                16,
                &"0".repeat(32),
                archive,
            )
            .expect_err(name)
            .to_string()
        };
        // Not in the same directory everywhere.
        let fails = ["/bin/false", "/usr/bin/false"]
            .into_iter()
            .find(|path| Path::new(path).exists());
        let fails = fails.expect("false");
        // More than a pipe holds.
        let large = |out: &mut dyn Write| out.write_all(&[0; 4 << 20]).context(|| "write".to_owned());
        assert!(make("gave up", fails, large).contains("mke2fs failed"));
        assert!(make("gave up in the end", fails, |_| Ok(())).contains("mke2fs failed"));
        assert!(make("missing", "/no/mke2fs", |_| Ok(())).contains("run /no/mke2fs"));
        // Ends, although `cat` would wait for more: the archive's own error counts.
        let bad = |_: &mut dyn Write| Err(Error::Image("bad".to_owned()));
        assert_eq!(make("bad archive", "/bin/cat", bad), "image: bad");
    }

    #[test]
    fn clone_keeps_content_and_holes() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let (src, dst) = (dir.path().join("src"), dir.path().join("dst"));
        let mut file = File::create(&src).expect("create");
        file.write_all(b"start").expect("write");
        file.seek(SeekFrom::Start(50 << 20)).expect("seek");
        file.write_all(b"middle").expect("write");
        file.set_len(200 << 20).expect("set size");
        clone_file(&src, &dst).expect("clone");
        assert!(
            fs::read(&src).expect("read") == fs::read(&dst).expect("read"),
            "the copy differs"
        );
        assert_eq!(fs::metadata(&dst).expect("metadata").mode() & 0o777, 0o600);
        let on_disk = fs::metadata(&dst).expect("metadata").blocks() * 512;
        assert!(on_disk < 1 << 20, "the copy takes {on_disk} bytes on disk");
        assert!(clone_file(&src, &dst).is_err(), "an existing file must not be replaced");
    }
}
