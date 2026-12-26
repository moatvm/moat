//! Making the file system.

use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, Write};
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

#[cfg(test)]
mod tests {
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
}
