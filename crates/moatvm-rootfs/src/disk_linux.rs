//! Writing the tree to disk and making the file system: the parts that need Linux.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::fs::{AtFlags, FileType, Gid, Mode, OFlags, ResolveFlags, Timespec, Timestamps, Uid, XattrFlags, makedev};

use crate::archive::Archive;
use crate::error::Context;
use crate::tree::{Content, Inode, InodeId, Kind, Tree};
use crate::{Error, Result, layer};

/// Whether owners, device nodes and file capabilities are written, which needs root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Privileges {
    Root,
    /// Through an archive that mke2fs reads. The owners and device nodes are only written into the file system.
    Tar,
    /// Leaves them out. For tests: such a file system is not what the image says.
    #[cfg(test)]
    None,
}

/// Checks that images can be converted here.
pub fn check(privileges: Privileges) -> Result<()> {
    if privileges == Privileges::Root && !rustix::process::geteuid().is_root() {
        return Err(Error::Unsupported(
            "converting images needs root, for the owners and device nodes in them",
        ));
    }
    Ok(())
}

/// The directory the tree is written to. All paths are looked up below it, by the kernel, without following links.
struct Staging(OwnedFd);

impl Staging {
    fn open(dir: &Path) -> io::Result<Self> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(Self(rustix::fs::open(dir, flags, Mode::empty())?))
    }

    fn open_below(&self, path: &[u8], flags: OFlags, mode: Mode) -> io::Result<OwnedFd> {
        let path = if path.is_empty() { b"." } else { path };
        let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
        Ok(rustix::fs::openat2(
            &self.0,
            path,
            flags | OFlags::CLOEXEC,
            mode,
            resolve,
        )?)
    }

    /// Opens the directory `path` is in and returns the last part of `path`.
    fn parent<'p>(&self, path: &'p [u8]) -> io::Result<(OwnedFd, &'p [u8])> {
        let (dir, name) = match path.iter().rposition(|&b| b == b'/') {
            Some(slash) => (&path[..slash], &path[slash + 1..]),
            None => (&b""[..], path),
        };
        Ok((
            self.open_below(dir, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())?,
            name,
        ))
    }

    fn create(&self, path: &[u8]) -> io::Result<File> {
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
        Ok(self.open_below(path, flags, Mode::RUSR | Mode::WUSR)?.into())
    }
}

/// Writes `tree` into the empty directory `dir`. The contents come from the layers' blobs.
pub fn extract(tree: &Tree, layers: &[PathBuf], dir: &Path, privileges: Privileges) -> Result<()> {
    let staging = Staging::open(dir).context(|| format!("open {}", dir.display()))?;
    let paths = tree.paths();
    let mut first: HashMap<InodeId, &[u8]> = HashMap::new();
    let mut wanted: HashMap<(usize, usize), InodeId> = HashMap::new();
    let mut links = Vec::new();

    for (path, id) in &paths {
        if let Some(&first) = first.get(id) {
            links.push((first, path));
            continue;
        }
        first.insert(*id, path);
        if let Kind::File {
            content: Content::Layer { layer, entry },
            ..
        } = &tree.inode(*id).kind
        {
            wanted.insert((*layer, *entry), *id);
        } else if !path.is_empty() {
            make(&staging, path, &tree.inode(*id).kind, privileges)
                .context(|| format!("create /{}", path.escape_ascii()))?;
        }
    }

    for (number, blob) in layers.iter().enumerate() {
        let what = || format!("unpack layer {number}");
        let mut archive = Archive::new(layer::open(blob).context(what)?);
        while let Some(entry) = archive.next().context(what)? {
            let Some(id) = wanted.remove(&(number, entry.number)) else {
                continue;
            };
            let path = first[&id];
            staging
                .create(path)
                .and_then(|mut file| archive.copy_content(&mut file))
                .context(|| format!("write /{}", path.escape_ascii()))?;
        }
    }
    if !wanted.is_empty() {
        return Err(Error::Image("a layer changed while it was unpacked".to_owned()));
    }

    let made = |id: InodeId| {
        privileges == Privileges::Root || !matches!(tree.inode(id).kind, Kind::CharDevice(..) | Kind::BlockDevice(..))
    };
    for (target, path) in links {
        let (from, from_name) = staging.parent(target).context(|| "open directory".to_owned())?;
        let (to, to_name) = staging.parent(path).context(|| "open directory".to_owned())?;
        match rustix::fs::linkat(from, from_name, to, to_name, AtFlags::empty()) {
            Err(rustix::io::Errno::NOENT) if privileges != Privileges::Root => Ok(()), // to a device node
            other => other,
        }
        .context(|| format!("link /{}", path.escape_ascii()))?;
    }
    // Backwards, so that a directory's time and mode are set after everything in it was written.
    for (path, id) in paths.iter().rev() {
        if first[id] == path.as_slice() && made(*id) {
            finish(&staging, path, tree, *id, privileges)
                .context(|| format!("set owner and mode of /{}", path.escape_ascii()))?;
        }
    }
    Ok(())
}

/// Writes `tree` as one archive in which every path appears once, for mke2fs. Nothing in it is made on this machine.
pub fn write_tar(tree: &Tree, layers: &[PathBuf], to: &Path) -> Result<()> {
    let what = || format!("write {}", to.display());
    let mut out = io::BufWriter::with_capacity(1 << 20, File::create_new(to).context(what)?);
    let paths = tree.paths();
    let mut first: HashMap<InodeId, &[u8]> = HashMap::new();
    let mut wanted: HashMap<(usize, usize), InodeId> = HashMap::new();
    let mut links = Vec::new();
    for (path, id) in &paths {
        if let Some(&target) = first.get(id) {
            links.push((target, path, *id));
            continue;
        }
        first.insert(*id, path);
        let inode = tree.inode(*id);
        match &inode.kind {
            Kind::File {
                content: Content::Layer { layer, entry },
                ..
            } => {
                wanted.insert((*layer, *entry), *id);
            }
            Kind::File {
                content: Content::Host(host),
                size,
            } => {
                entry(&mut out, path, inode, None).context(what)?;
                let copied = File::open(host)
                    .and_then(|mut f| io::copy(&mut f, &mut out))
                    .context(what)?;
                pad(&mut out, copied, *size).context(what)?;
            }
            _ => entry(&mut out, path, inode, None).context(what)?,
        }
    }
    for (number, blob) in layers.iter().enumerate() {
        let what = || format!("unpack layer {number}");
        let mut archive = Archive::new(layer::open(blob).context(what)?);
        while let Some(item) = archive.next().context(what)? {
            let Some(id) = wanted.remove(&(number, item.number)) else {
                continue;
            };
            let inode = tree.inode(id);
            let Kind::File { size, .. } = &inode.kind else { continue };
            entry(&mut out, first[&id], inode, None).context(what)?;
            let mut counted = Counted(&mut out, 0);
            archive.copy_content(&mut counted).context(what)?;
            let copied = counted.1;
            pad(&mut out, copied, *size).context(what)?;
        }
    }
    if !wanted.is_empty() {
        return Err(Error::Image("a layer changed while it was unpacked".to_owned()));
    }
    // Last, so that what they point to is there.
    for (target, path, id) in links {
        entry(&mut out, path, tree.inode(id), Some(target)).context(what)?;
    }
    out.write_all(&[0; 1024]).and_then(|()| out.flush()).context(what)
}

struct Counted<'a, W>(&'a mut W, u64);

impl<W: Write> Write for Counted<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.0.write(buf)?;
        self.1 += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn pad(out: &mut impl Write, copied: u64, size: u64) -> io::Result<()> {
    if copied != size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    out.write_all(&[0; 512][..(size.next_multiple_of(512) - size) as usize])
}

/// The header of one entry. Long names in GNU's way: their bytes are taken as they are, whatever the locale is.
fn entry(out: &mut impl Write, path: &[u8], inode: &Inode, link: Option<&[u8]>) -> io::Result<()> {
    let special = |kind: tar::EntryType, name: &[u8], content: &[u8], out: &mut dyn Write| -> io::Result<()> {
        let mut header = tar::Header::new_gnu();
        header.as_mut_bytes()[..name.len()].copy_from_slice(name);
        header.set_entry_type(kind);
        header.set_size(content.len() as u64);
        header.set_cksum();
        out.write_all(header.as_bytes())?;
        out.write_all(content)?;
        out.write_all(&vec![0; content.len().next_multiple_of(512) - content.len()])
    };
    if link.is_none() && !inode.xattrs.is_empty() {
        let mut records = Vec::new();
        for (key, value) in &inode.xattrs {
            let rest = key.len() + value.len() + " SCHILY.xattr.=\n".len();
            let mut length = rest + 1;
            while length != rest + length.to_string().len() {
                length = rest + length.to_string().len();
            }
            records.extend_from_slice(format!("{length} SCHILY.xattr.{key}=").as_bytes());
            records.extend_from_slice(value);
            records.push(b'\n');
        }
        special(tar::EntryType::XHeader, b"xattrs", &records, out)?;
    }
    let mut name = b"./".to_vec();
    name.extend_from_slice(path);
    let mut header = tar::Header::new_gnu();
    header.set_mode(inode.mode);
    header.set_uid(inode.uid.into());
    header.set_gid(inode.gid.into());
    header.set_mtime(inode.mtime.min(1 << 33));
    header.set_size(0);
    let mut target: Vec<u8> = Vec::new();
    let kind = match (&inode.kind, link) {
        (_, Some(link)) => {
            target = [b"./", link].concat();
            tar::EntryType::Link
        }
        (Kind::Directory, _) => tar::EntryType::Directory,
        (Kind::Symlink(to), _) => {
            target.clone_from(to);
            tar::EntryType::Symlink
        }
        (Kind::Fifo, _) => tar::EntryType::Fifo,
        (Kind::CharDevice(major, minor), _) => {
            header.set_device_major(*major)?;
            header.set_device_minor(*minor)?;
            tar::EntryType::Char
        }
        (Kind::BlockDevice(major, minor), _) => {
            header.set_device_major(*major)?;
            header.set_device_minor(*minor)?;
            tar::EntryType::Block
        }
        (Kind::File { size, .. }, _) => {
            header.set_size(*size);
            tar::EntryType::Regular
        }
    };
    header.set_entry_type(kind);
    for (kind, text, at) in [(b'L', &name, 0), (b'K', &target, 157)] {
        if text.len() > 100 {
            let mut text = text.clone();
            text.push(0);
            special(tar::EntryType::new(kind), b"././@LongLink", &text, out)?;
        }
        let short = &text[..text.len().min(100)];
        header.as_mut_bytes()[at..at + short.len()].copy_from_slice(short);
    }
    header.set_cksum();
    out.write_all(header.as_bytes())
}

/// Creates everything but files with content from a layer.
fn make(staging: &Staging, path: &[u8], kind: &Kind, privileges: Privileges) -> io::Result<()> {
    let owner = Mode::RUSR | Mode::WUSR;
    let device = |file_type, major, minor| -> io::Result<()> {
        if privileges == Privileges::Root {
            let (dir, name) = staging.parent(path)?;
            rustix::fs::mknodat(dir, name, file_type, owner, makedev(major, minor))?;
        }
        Ok(())
    };
    match kind {
        Kind::Directory => {
            let (dir, name) = staging.parent(path)?;
            rustix::fs::mkdirat(dir, name, Mode::RWXU)?;
        }
        Kind::Symlink(target) => {
            let (dir, name) = staging.parent(path)?;
            rustix::fs::symlinkat(target.as_slice(), dir, name)?;
        }
        Kind::Fifo => {
            let (dir, name) = staging.parent(path)?;
            rustix::fs::mknodat(dir, name, FileType::Fifo, owner, 0)?;
        }
        Kind::CharDevice(major, minor) => device(FileType::CharacterDevice, *major, *minor)?,
        Kind::BlockDevice(major, minor) => device(FileType::BlockDevice, *major, *minor)?,
        Kind::File { content, .. } => {
            if let Content::Host(host) = content {
                io::copy(&mut File::open(host)?, &mut staging.create(path)?)?;
            }
        }
    }
    Ok(())
}

/// Sets owner, extended attributes, mode and time. In this order: a new owner clears setuid and capabilities.
fn finish(staging: &Staging, path: &[u8], tree: &Tree, id: InodeId, privileges: Privileges) -> io::Result<()> {
    let inode = tree.inode(id);
    let (dir, name) = if path.is_empty() {
        (
            staging.open_below(b"", OFlags::PATH | OFlags::DIRECTORY, Mode::empty())?,
            &b"."[..],
        )
    } else {
        staging.parent(path)?
    };
    if privileges == Privileges::Root {
        let (uid, gid) = (Uid::from_raw(inode.uid), Gid::from_raw(inode.gid));
        rustix::fs::chownat(&dir, name, Some(uid), Some(gid), AtFlags::SYMLINK_NOFOLLOW)?;
        if !inode.xattrs.is_empty() && matches!(inode.kind, Kind::File { .. } | Kind::Directory) {
            let file = staging.open_below(path, OFlags::RDONLY, Mode::empty())?;
            for (key, value) in &inode.xattrs {
                rustix::fs::fsetxattr(&file, key.as_str(), value, XattrFlags::empty())?;
            }
        }
    }
    if !matches!(inode.kind, Kind::Symlink(_)) {
        // The name is no symlink, so this follows nothing.
        rustix::fs::chmodat(&dir, name, Mode::from_raw_mode(inode.mode), AtFlags::empty())?;
    }
    let time = Timespec {
        // ext4 with 256-byte inodes ends in 2446; what lies beyond is nonsense in the archive.
        tv_sec: i64::try_from(inode.mtime.min(1 << 33)).unwrap_or(0),
        tv_nsec: 0,
    };
    let times = Timestamps {
        last_access: time,
        last_modification: time,
    };
    rustix::fs::utimensat(&dir, name, &times, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(())
}

/// Makes a sparse file of `size` bytes at `dst` with an ext4 file system that holds `src`. `seed` is 32 hex digits
/// and decides about the UUID, so that the same image gives the same file system.
pub fn make_ext4(src: &Path, dst: &Path, size: u64, inodes: u64, seed: &str) -> Result<()> {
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
    let output = tool(&std::env::var("MOAT_MKE2FS").unwrap_or_else(|_| "mkfs.ext4".to_owned()))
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
        .arg("-d")
        .args([src, dst])
        .env("E2FSPROGS_FAKE_TIME", "1")
        .stdin(Stdio::null())
        .output();
    let output = match output {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Error::Unsupported(
                "mkfs.ext4 is missing: install e2fsprogs 1.43 or newer",
            ));
        }
        other => other.context(|| "run mkfs.ext4".to_owned())?,
    };
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!("mkfs.ext4 failed: {}", message.trim()))).context(what);
    }
    Ok(())
}

/// A command of the system. Debian leaves the directories of the administrator's commands out of a normal user's PATH.
pub fn tool(name: &str) -> Command {
    // Never an empty first entry: that would mean the current directory.
    let path = std::env::var_os("PATH").filter(|p| !p.is_empty());
    let mut path = path.unwrap_or_else(|| "/usr/bin:/bin".into());
    path.push(":/usr/sbin:/sbin");
    let mut command = Command::new(name);
    command.env("PATH", path);
    command
}

/// Copies the file `src` to the new file `dst`: shared blocks where the file system can do that, otherwise only the
/// parts that hold data. Only the owner may read the copy, from the start: a VM will write to it, and somebody who has
/// opened it once can go on reading.
pub fn clone_file(src: &Path, dst: &Path) -> io::Result<()> {
    let from = File::open(src)?;
    let to = File::options().write(true).create_new(true).mode(0o600).open(dst)?;
    let copied = match rustix::fs::ioctl_ficlone(&to, &from) {
        Ok(()) => Ok(()),
        Err(_) => copy_sparse(from, &to),
    };
    if copied.is_err() {
        let _ = fs::remove_file(dst);
    }
    copied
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
