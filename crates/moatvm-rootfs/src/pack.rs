//! Writing the flattened image as one tar archive, which mke2fs makes the file system from.
//!
//! Owners, device nodes and file capabilities are only bytes in it. So nothing here needs root, and no name from the
//! image is ever used as a name on the host.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Write};
use std::path::PathBuf;

use tar::{EntryType, Header};

use crate::archive::Archive;
use crate::error::Context;
use crate::tree::{Content, Inode, InodeId, Kind, Tree};
use crate::{Error, Result, layer};

const BLOCK: u64 = 512;
/// What a header has room for, for the path and for the target of a link.
const SHORT: usize = 100;
/// ext4 with 256-byte inodes ends in 2446; what lies beyond is nonsense in the archive.
const MAX_TIME: u64 = 1 << 33;

/// As many names a file may have in ext4, and subdirectories a directory without losing count. mke2fs does not look at
/// that: the counter has 16 bits and would start again from zero.
const MAX_LINKS: u32 = 65_000;

/// Writes `tree` to `out`. The contents come from the layers' blobs. Every path appears once, directories before what
/// is in them and hard links after what they point to.
pub fn write(tree: &Tree, layers: &[PathBuf], out: &mut dyn Write) -> Result<()> {
    let what = || "write the file system".to_owned();
    let paths = tree.paths();
    let mut first: HashMap<InodeId, &[u8]> = HashMap::new();
    let mut wanted: HashMap<(usize, usize), InodeId> = HashMap::new();
    let mut links = Vec::new();
    let mut counts: HashMap<&[u8], u32> = HashMap::new();

    for (path, id) in &paths {
        // mke2fs has made it as a directory already, and would not take that out again whole.
        if path == b"lost+found" && tree.inode(*id).kind != Kind::Directory {
            return Err(Error::Image("/lost+found is not a directory".to_owned()));
        }
        let counts_for = match first.get(id) {
            Some(&target) => Some(target),
            None if tree.inode(*id).kind == Kind::Directory => {
                Some(&path[..path.iter().rposition(|&b| b == b'/').unwrap_or(0)])
            }
            None => None,
        };
        if let Some(path) = counts_for {
            let count = counts.entry(path).or_insert(0);
            *count += 1;
            // Every file has its first name, and every directory `.` and `..`.
            if *count > MAX_LINKS - 2 {
                return Err(Error::Image(format!("/{} has too many links", path.escape_ascii())));
            }
        }
        if let Some(&target) = first.get(id) {
            links.push((path, *id, target));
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
                let mut file = File::open(host).context(|| format!("open {}", host.display()))?;
                header(out, path, inode).context(what)?;
                content(out, *size, |out| io::copy(&mut file, out).map(drop))
                    .context(|| format!("copy {}", host.display()))?;
            }
            _ => header(out, path, inode).context(what)?,
        }
    }

    for (number, blob) in layers.iter().enumerate() {
        let unpack = || format!("unpack layer {number}");
        let mut archive = Archive::new(layer::open(blob).context(unpack)?);
        while let Some(entry) = archive.next_entry().context(unpack)? {
            let Some(id) = wanted.remove(&(number, entry.number)) else {
                continue;
            };
            let inode = tree.inode(id);
            let Kind::File { size, .. } = inode.kind else { continue };
            header(out, first[&id], inode).context(what)?;
            content(out, size, |mut out| archive.copy_content(&mut out)).context(unpack)?;
        }
    }
    if !wanted.is_empty() {
        return Err(Error::Image("a layer changed while it was unpacked".to_owned()));
    }

    for (path, id, target) in links {
        link(out, path, tree.inode(id), target).context(what)?;
    }
    // Two empty blocks are the end.
    out.write_all(&[0; 2 * BLOCK as usize])
        .and_then(|()| out.flush())
        .context(what)
}

/// Writes what `copy` writes, and the padding after it. The header has promised `size` bytes: with fewer or more, the
/// reader would take content for headers.
fn content(out: &mut dyn Write, size: u64, copy: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> io::Result<()> {
    let mut exact = Exact { out, left: size };
    copy(&mut exact)?;
    if exact.left != 0 {
        return Err(changed());
    }
    pad(out, size)
}

struct Exact<'a> {
    out: &'a mut dyn Write,
    left: u64,
}

impl Write for Exact<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.left {
            return Err(changed());
        }
        let written = self.out.write(buf)?;
        self.left -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

fn changed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "a file changed while it was copied")
}

fn pad(out: &mut dyn Write, size: u64) -> io::Result<()> {
    out.write_all(&[0; BLOCK as usize][..(size.next_multiple_of(BLOCK) - size) as usize])
}

/// Writes everything of an entry but its content.
fn header(out: &mut dyn Write, path: &[u8], inode: &Inode) -> io::Result<()> {
    let mut header = metadata(inode);
    let mut target = &b""[..];
    let kind = match &inode.kind {
        Kind::Directory => EntryType::Directory,
        Kind::File { size, .. } => {
            header.set_size(*size);
            EntryType::Regular
        }
        Kind::Symlink(to) => {
            target = to;
            // Linux knows no other mode for them.
            header.set_mode(0o777);
            EntryType::Symlink
        }
        Kind::CharDevice(major, minor) => {
            header.set_device_major(*major)?;
            header.set_device_minor(*minor)?;
            EntryType::Char
        }
        Kind::BlockDevice(major, minor) => {
            header.set_device_major(*major)?;
            header.set_device_minor(*minor)?;
            EntryType::Block
        }
        Kind::Fifo => EntryType::Fifo,
    };
    if let Some(capability) = &inode.capability {
        extension(
            out,
            EntryType::XHeader,
            &record("SCHILY.xattr.security.capability", capability),
        )?;
    }
    entry(out, header, kind, path, target)
}

/// Writes a hard link. mke2fs sets the metadata of the file again from it, so it has to be the same.
fn link(out: &mut dyn Write, path: &[u8], inode: &Inode, target: &[u8]) -> io::Result<()> {
    entry(out, metadata(inode), EntryType::Link, path, &below_root(target))
}

fn metadata(inode: &Inode) -> Header {
    let mut header = Header::new_gnu();
    header.set_mode(inode.mode);
    header.set_uid(inode.uid.into());
    header.set_gid(inode.gid.into());
    header.set_mtime(inode.mtime.min(MAX_TIME));
    header.set_size(0);
    header
}

/// mke2fs looks everything up from the root of the file system; the root itself is `./`.
fn below_root(path: &[u8]) -> Vec<u8> {
    [b"./", path].concat()
}

fn entry(out: &mut dyn Write, mut header: Header, kind: EntryType, path: &[u8], target: &[u8]) -> io::Result<()> {
    header.set_entry_type(kind);
    // Long names in the way of GNU tar and not as PAX records, which have to be UTF-8.
    for (long, text, at) in [
        (EntryType::GNULongName, &below_root(path)[..], 0),
        (EntryType::GNULongLink, target, 157),
    ] {
        if text.len() > SHORT {
            extension(out, long, &[text, b"\0"].concat())?;
        }
        let short = &text[..text.len().min(SHORT)];
        header.as_mut_bytes()[at..at + short.len()].copy_from_slice(short);
    }
    header.set_cksum();
    out.write_all(header.as_bytes())
}

/// Writes an entry that says something about the next one.
fn extension(out: &mut dyn Write, kind: EntryType, content: &[u8]) -> io::Result<()> {
    let mut header = Header::new_gnu();
    let name = b"././@LongLink";
    header.as_mut_bytes()[..name.len()].copy_from_slice(name);
    header.set_entry_type(kind);
    header.set_size(content.len() as u64);
    header.set_cksum();
    out.write_all(header.as_bytes())?;
    out.write_all(content)?;
    pad(out, content.len() as u64)
}

/// A PAX record: `<length of the record> <key>=<value>\n`.
fn record(key: &str, value: &[u8]) -> Vec<u8> {
    let rest = key.len() + value.len() + 3;
    let mut length = rest + 1;
    // The length counts its own digits.
    while length != rest + length.to_string().len() {
        length = rest + length.to_string().len();
    }
    let mut record = format!("{length} {key}=").into_bytes();
    record.extend_from_slice(value);
    record.push(b'\n');
    record
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::tests::{pax, raw};
    use crate::tree::tests::{Entry, Entry::*, archive};

    /// Flattens `layers`, writes the tree and returns it with the archive.
    fn pack(layers: &[&[u8]]) -> (Tree, Vec<u8>) {
        let dir = tempfile::tempdir().expect("temporary directory");
        let mut tree = Tree::default();
        let mut blobs = Vec::new();
        for (number, layer) in layers.iter().enumerate() {
            tree.apply(number, *layer).expect("a valid layer");
            blobs.push(dir.path().join(number.to_string()));
            std::fs::write(&blobs[number], layer).expect("write");
        }
        let host = dir.path().join("init");
        std::fs::write(&host, "from the host").expect("write");
        tree.add_file("/init", host, 13, 0o755).expect("add");
        let mut out = Vec::new();
        write(&tree, &blobs, &mut out).expect("pack");
        (tree, out)
    }

    /// What there is at every path, with hard links as the number of the path they share a file with.
    fn listing(tree: &Tree, archive: &[u8]) -> Vec<String> {
        let mut contents = HashMap::new();
        let mut reader = Archive::new(archive);
        while let Some(entry) = reader.next_entry().expect("a valid archive") {
            let mut content = Vec::new();
            reader.copy_content(&mut content).expect("read");
            contents.insert(entry.number, content);
        }
        let mut seen = HashMap::new();
        let paths = tree.paths();
        let line = |(number, (path, id)): (usize, &(Vec<u8>, InodeId))| {
            let same = *seen.entry(*id).or_insert(number);
            let inode = tree.inode(*id);
            let kind = match &inode.kind {
                Kind::File {
                    content: Content::Layer { entry, .. },
                    ..
                } => format!("{:?}", contents[entry].escape_ascii().to_string()),
                other => format!("{other:?}"),
            };
            format!(
                "{} #{same} {kind} {:o} {}:{} {} {:?}",
                path.escape_ascii(),
                inode.mode,
                inode.uid,
                inode.gid,
                inode.mtime,
                inode.capability
            )
        };
        paths.iter().enumerate().map(line).collect()
    }

    #[test]
    fn everything_arrives_unchanged() {
        let long = |c: &str, parts: usize| vec![c.repeat(200); parts].join("/");
        let (deep, far) = (long("d", 15), long("t", 20));
        let mut odd = [
            pax(&[
                ("path", deep.as_bytes()),
                ("uid", b"4294967295"),
                ("mtime", b"8000000000"),
                ("SCHILY.xattr.user.x", b"dropped"),
                (
                    "SCHILY.xattr.security.capability",
                    b"\x01\0\0\x02\0\n12 a=b\n\0\0\0\0\0\0\0",
                ),
            ]),
            raw(EntryType::Regular, "", 3, b"abc"),
            pax(&[
                ("path", format!("{deep}.link").as_bytes()),
                ("linkpath", deep.as_bytes()),
            ]),
            raw(EntryType::Link, "", 0, b""),
            pax(&[("linkpath", far.as_bytes())]),
            raw(EntryType::Symlink, "far", 0, b""),
            pax(&[("path", b"not\xffutf8\n\x1b]0;x\x07")]),
            raw(EntryType::Regular, "", 512, &[b'x'; 512]),
            raw(EntryType::Fifo, "fifo", 0, b""),
        ]
        .concat();
        // What looks like an archive inside of a file stays a file.
        let inner = archive(&[File("inner", "content")]);
        odd.extend(raw(EntryType::Regular, "archive.tar", inner.len() as u64, &inner));
        // Exactly as long as a header has room for, one less and one more, with and without the `./`.
        let names: Vec<_> = (97..=101).map(|length| "n".repeat(length)).collect();
        let mut edges: Vec<Entry> = names
            .iter()
            .map(|name| File(&name[..name.len().min(100)], ""))
            .collect();
        edges.extend([Device("null"), Dir("empty", 0o1777), File("empty/f", "old")]);

        let (tree, packed) = pack(&[
            &archive(&edges),
            &odd,
            &archive(&[File("empty/f", "new"), Hardlink("empty/g", "empty/f")]),
        ]);
        let mut again = Tree::default();
        again.apply(0, &packed[..]).expect("a valid archive");
        let all = listing(&again, &packed);
        assert_eq!(all.len(), tree.paths().len());
        for ((path, id), line) in tree.paths().iter().zip(&all) {
            let inode = tree.inode(*id);
            let name = path.escape_ascii().to_string();
            assert!(line.starts_with(&name), "{name}: {line}");
            let mode = if let Kind::Symlink(_) = inode.kind {
                0o777
            } else {
                inode.mode
            };
            let rest = format!(
                " {mode:o} {}:{} {} {:?}",
                inode.uid, inode.gid, inode.mtime, inode.capability
            );
            assert!(line.ends_with(&rest), "{name}: {line} should end with{rest}");
        }
        let line = |start: &str| all.iter().find(|line| line.starts_with(start)).expect(start);
        assert!(line(&format!("{deep} ")).contains(r#""abc""#));
        assert!(line("empty/g ").contains(r#""new""#));
        assert!(line("far ").contains("Symlink"));
        assert!(line("init ").contains("from the host"));
        assert!(line("not").contains("xxx"));
        let number = |start: &str| line(start).split(' ').nth(1).map(str::to_owned);
        assert_eq!(number(&format!("{deep} ")), number(&format!("{deep}.link ")));
        assert_eq!(number("empty/f "), number("empty/g "));
        assert!(!all.iter().any(|line| line.starts_with("inner")));
    }

    #[test]
    fn links_are_bounded() {
        let names: Vec<_> = (0..MAX_LINKS).map(|n| format!("d/{n}")).collect();
        let mut files = vec![File("a", "")];
        files.extend(names.iter().map(|name| Hardlink(name, "a")));
        let directories = names.iter().map(|name| Dir(name, 0o755)).collect();
        for (path, entries) in [("a", files), ("d", directories)] {
            let mut tree = Tree::default();
            tree.apply(0, &archive(&entries)[..]).expect("a valid layer");
            let error = write(&tree, &[], &mut io::sink()).expect_err(path).to_string();
            assert_eq!(error, format!("image: /{path} has too many links"));
        }
    }

    #[test]
    fn files_that_change_are_noticed() {
        for size in [0, 12, 14, 600] {
            let dir = tempfile::tempdir().expect("temporary directory");
            let host = dir.path().join("init");
            std::fs::write(&host, "from the host").expect("write");
            let mut tree = Tree::default();
            tree.add_file("/init", host, size, 0o755).expect("add");
            assert!(write(&tree, &[], &mut Vec::new()).is_err(), "{size} instead of 13");
        }
        let layer = archive(&[File("a", "a"), File("b", "b")]);
        let dir = tempfile::tempdir().expect("temporary directory");
        let blob = dir.path().join("layer");
        std::fs::write(&blob, archive(&[File("a", "a")])).expect("write");
        let mut tree = Tree::default();
        tree.apply(0, &layer[..]).expect("a valid layer");
        assert!(write(&tree, &[blob], &mut Vec::new()).is_err(), "a file is missing");
    }
}
