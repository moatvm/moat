//! Files between the host and the guest, one per connection.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, chown, fchown};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use moatvm_proto::frame::{self, Kind, MAX_DATA};
use moatvm_proto::{Error, Reply};
use nix::fcntl::OFlag;
use nix::unistd::Uid;

use crate::resolve::User;

/// Sends a regular file.
pub fn get(stream: &UnixStream, path: &str) -> Result<(), Error> {
    let mut file = match open(path) {
        Ok(file) => file,
        Err(message) => return frame::send(stream, &Reply::Error { message }),
    };
    frame::send(stream, &Reply::Ok)?;
    let mut buf = vec![0; MAX_DATA];
    loop {
        match file.read(&mut buf) {
            Ok(0) => return frame::write(stream, Kind::Eof, &[]),
            Ok(n) => frame::write(stream, Kind::Data, &buf[..n])?,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                let message = format!("{path}: {err}");
                return frame::send(stream, &Reply::Error { message });
            }
        }
    }
}

fn open(path: &str) -> Result<File, String> {
    let text = |err: io::Error| format!("{path}: {err}");
    // Non-blocking: opening a pipe without a writer would wait for ever.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NONBLOCK.bits())
        .open(path)
        .map_err(text)?;
    if !file.metadata().map_err(text)?.is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    Ok(file)
}

/// Receives a file. It gets its name when it is complete, so nobody sees half of it.
pub fn put(stream: &UnixStream, path: &str, mode: u32, user: &str) -> Result<(), Error> {
    let mut partial = match Partial::create(Path::new(path), mode, user) {
        Ok(partial) => partial,
        Err(message) => return frame::send(stream, &Reply::Error { message }),
    };
    frame::send(stream, &Reply::Ok)?;
    let mut result = Ok(());
    loop {
        let frame = frame::read(stream)?.ok_or(Error::Closed)?;
        match frame.kind {
            // After an error the rest is read and dropped: the host listens for the reply only when it is done.
            Kind::Data if result.is_ok() => result = partial.file.write_all(&frame.payload),
            Kind::Data => {}
            Kind::Eof => break,
            kind => return Err(Error::Unexpected(kind)),
        }
    }
    let reply = match result.and_then(|()| partial.finish()) {
        Ok(()) => Reply::Ok,
        Err(err) => Reply::Error {
            message: format!("{path}: {err}"),
        },
    };
    frame::send(stream, &reply)
}

/// A file under a temporary name. It is removed unless it was finished.
struct Partial {
    file: File,
    temporary: PathBuf,
    path: PathBuf,
}

impl Partial {
    fn create(path: &Path, mode: u32, user: &str) -> Result<Self, String> {
        static NEXT: AtomicU64 = AtomicU64::new(0);

        let (Some(dir), Some(_), true) = (path.parent(), path.file_name(), path.is_absolute()) else {
            return Err(format!("{} is not an absolute path of a file", path.display()));
        };
        if mode & !0o777 != 0 {
            return Err(format!("invalid mode {mode:o}"));
        }
        let user = User::lookup(Path::new("/"), user)?;
        // Without root (in tests) everything belongs to the user init runs as.
        let owner = Uid::effective().is_root().then_some((user.uid, user.gid));
        let text = |err: io::Error| format!("{}: {err}", path.display());

        create_dirs(dir, owner).map_err(text)?;
        let temporary = dir.join(format!(".moat-{}.partial", NEXT.fetch_add(1, Ordering::Relaxed)));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(text)?;
        let partial = Self {
            file,
            temporary,
            path: path.to_owned(),
        };
        if let Some((uid, gid)) = owner {
            fchown(&partial.file, Some(uid), Some(gid)).map_err(text)?;
        }
        partial
            .file
            .set_permissions(Permissions::from_mode(mode))
            .map_err(text)?;
        Ok(partial)
    }

    fn finish(self) -> io::Result<()> {
        fs::rename(&self.temporary, &self.path)
        // Dropping it finds nothing to remove.
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temporary);
    }
}

/// Creates the missing directories of a path and gives them, but not those that exist, to `owner`.
fn create_dirs(dir: &Path, owner: Option<(u32, u32)>) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        create_dirs(parent, owner)?;
    }
    match DirBuilder::new().mode(0o755).create(dir) {
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        result => result?,
    }
    if let Some((uid, gid)) = owner {
        chown(dir, Some(uid), Some(gid))?;
    }
    Ok(())
}
