//! The flattened image: what the layers add up to.
//!
//! The tree is built in memory from the layers' headers, without touching the disk, and written into the file system
//! afterwards. So nothing ever follows a symlink of the image on the host: every directory in the tree is one this code
//! decided on.
//!
//! The rules are those of the OCI image spec:
//!
//! - An entry replaces what was at its path. A directory over a directory only changes the metadata.
//! - The parent directories of an entry are looked up through symlinks inside the image, where `/` is the image's root
//!   and `..` ends there. Missing ones are made.
//! - `.wh.name` deletes `name` of lower layers, `.wh..wh..opq` everything of lower layers in its directory.
//! - A hard link shares the file it points to, also when a later layer replaces that path.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

use tar::EntryType;

use crate::archive::{Archive, Entry};
use crate::{Error, Result};

/// Images with more entries than this are refused.
const MAX_ENTRIES: usize = 4_000_000;
/// Longer paths do not exist on Linux.
const MAX_PATH: usize = 4096;
/// Neither do longer names.
const MAX_NAME: usize = 255;
/// The largest device numbers of Linux.
const MAX_DEVICE: (u32, u32) = (0xfff, 0xf_ffff);
/// The most that all paths, symlink targets and extended attributes may have together, in bytes. Directories with long
/// names and symlinks to them would otherwise give every small entry a path of 4 KiB in memory.
const MAX_TEXT: usize = 256 << 20;
/// As many symlinks as Linux follows in one path.
const MAX_SYMLINKS: usize = 40;
/// The layer of what Moat adds itself: above all layers of the image.
const ADDED: usize = usize::MAX;

pub type NodeId = usize;
pub type InodeId = usize;

/// What a file is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Directory,
    File { size: u64, content: Content },
    Symlink(Vec<u8>),
    CharDevice(u32, u32),
    BlockDevice(u32, u32),
    Fifo,
}

/// Where a file's content comes from.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Content {
    /// Entry number `entry` of layer number `layer`, both from 0.
    Layer { layer: usize, entry: usize },
    /// A file on this machine.
    Host(PathBuf),
}

/// A file without its name. Hard links share it.
#[derive(Clone, Debug)]
pub struct Inode {
    pub kind: Kind,
    /// Permission bits with setuid, setgid and sticky.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// Seconds since 1970.
    pub mtime: u64,
    /// The file capabilities, as Linux keeps them in the attribute `security.capability`.
    pub capability: Option<Vec<u8>>,
}

impl Inode {
    fn directory(mode: u32) -> Self {
        Self::root_owned(Kind::Directory, mode)
    }

    fn root_owned(kind: Kind, mode: u32) -> Self {
        Self {
            kind,
            mode,
            uid: 0,
            gid: 0,
            mtime: 0,
            capability: None,
        }
    }
}

/// A name in a directory.
#[derive(Debug)]
struct Node {
    parent: NodeId,
    name: Vec<u8>,
    /// Empty for everything but directories.
    children: BTreeMap<Vec<u8>, NodeId>,
    inode: InodeId,
    /// The layer that last declared this path.
    layer: usize,
    /// The length of the path from the root to here.
    path_length: usize,
}

/// A flattened image. Node 0 is the root and its own parent. Deleted nodes stay in the lists, unreachable.
#[derive(Debug)]
pub struct Tree {
    nodes: Vec<Node>,
    inodes: Vec<Inode>,
    /// What counts towards [`MAX_TEXT`].
    text: usize,
}

const ROOT: NodeId = 0;

impl Default for Tree {
    fn default() -> Self {
        Self {
            nodes: vec![Node {
                parent: ROOT,
                name: Vec::new(),
                children: BTreeMap::new(),
                inode: 0,
                layer: 0,
                path_length: 0,
            }],
            inodes: vec![Inode::directory(0o755)],
            text: 0,
        }
    }
}

impl Tree {
    /// Puts layer number `layer` on top, read from its tar archive.
    pub fn apply(&mut self, layer: usize, archive: impl Read) -> Result<()> {
        let bad = |e: &dyn std::fmt::Display| Error::Image(format!("layer {layer}: {e}"));
        let mut archive = Archive::new(archive);
        while let Some(entry) = archive.next_entry().map_err(|e| bad(&e))? {
            self.apply_entry(layer, &entry)
                .map_err(|e| bad(&format!("{}: {e}", entry.path.escape_ascii())))?;
            if self.nodes.len() > MAX_ENTRIES || self.inodes.len() > MAX_ENTRIES {
                return Err(bad(&"the image has too many files"));
            }
        }
        Ok(())
    }

    fn apply_entry(&mut self, layer: usize, entry: &Entry) -> std::result::Result<(), String> {
        let Some((parent, name)) = split(&clean(&entry.path)?) else {
            // The root itself: only its metadata counts.
            if entry.kind.is_dir() {
                self.inodes[0] = self.inode_of(entry, Kind::Directory)?;
            }
            return Ok(());
        };
        if let Some(hidden) = name.strip_prefix(b".wh.") {
            // Nothing there means nothing to hide.
            if let Some(dir) = self.walk(ROOT, &parent, None, &mut 0)? {
                if hidden == b".wh..opq" {
                    self.prune(dir, layer);
                } else if !hidden.starts_with(b".wh.")
                    && let Some(&child) = self.nodes[dir].children.get(hidden)
                    && self.nodes[child].layer < layer
                {
                    self.nodes[dir].children.remove(hidden);
                }
            }
            return Ok(());
        }

        let kind = match entry.kind {
            EntryType::Regular | EntryType::Continuous => Kind::File {
                size: entry.size,
                content: Content::Layer {
                    layer,
                    entry: entry.number,
                },
            },
            EntryType::Directory => Kind::Directory,
            EntryType::Symlink => {
                let target = entry.link.clone().ok_or("a symlink without a target")?;
                if target.is_empty() || target.len() >= MAX_PATH || target.contains(&0) {
                    return Err("invalid symlink target".to_owned());
                }
                Kind::Symlink(target)
            }
            EntryType::Char | EntryType::Block => {
                let (major, minor) = entry.device.ok_or("a device without a number")?;
                if major > MAX_DEVICE.0 || minor > MAX_DEVICE.1 {
                    return Err("an invalid device number".to_owned());
                }
                if entry.kind == EntryType::Char {
                    Kind::CharDevice(major, minor)
                } else {
                    Kind::BlockDevice(major, minor)
                }
            }
            EntryType::Fifo => Kind::Fifo,
            EntryType::Link => {
                let target = entry.link.as_ref().ok_or("a hard link without a target")?;
                let inode = self.link_target(target)?;
                let dir = self.make_directory(&parent, layer)?;
                return self.put(dir, name, inode, layer);
            }
            // Types that mean nothing on Linux.
            _ => return Ok(()),
        };
        let inode = self.inode_of(entry, kind)?;
        self.inodes.push(inode);
        let inode = self.inodes.len() - 1;
        let dir = self.make_directory(&parent, layer)?;
        self.put(dir, name, inode, layer)
    }

    fn link_target(&mut self, target: &[u8]) -> std::result::Result<InodeId, String> {
        let missing = || format!("the target of the hard link does not exist: {}", target.escape_ascii());
        let (parent, name) = split(&clean(target)?).ok_or_else(missing)?;
        let dir = self.walk(ROOT, &parent, None, &mut 0)?.ok_or_else(missing)?;
        let node = *self.nodes[dir].children.get(&name).ok_or_else(missing)?;
        let inode = self.nodes[node].inode;
        if self.inodes[inode].kind == Kind::Directory {
            return Err("a hard link to a directory".to_owned());
        }
        Ok(inode)
    }

    fn is_dir(&self, node: NodeId) -> bool {
        self.inodes[self.nodes[node].inode].kind == Kind::Directory
    }

    /// Sets `dir/name` to `inode`. A directory over a directory keeps what is in it.
    fn put(&mut self, dir: NodeId, name: Vec<u8>, inode: InodeId, layer: usize) -> std::result::Result<(), String> {
        if let Some(&old) = self.nodes[dir].children.get(&name)
            && self.is_dir(old)
            && self.inodes[inode].kind == Kind::Directory
        {
            self.nodes[old].inode = inode;
            self.nodes[old].layer = layer;
            return Ok(());
        }
        // The name in the archive can be short and lead through symlinks to a long path.
        let path_length = self.nodes[dir].path_length + 1 + name.len();
        if path_length >= MAX_PATH {
            return Err("the path is too long".to_owned());
        }
        if name.len() > MAX_NAME {
            return Err("a name is too long".to_owned());
        }
        self.count_text(path_length)?;
        let id = self.nodes.len();
        self.nodes.push(Node {
            parent: dir,
            name: name.clone(),
            children: BTreeMap::new(),
            inode,
            layer,
            path_length,
        });
        self.nodes[dir].children.insert(name, id);
        Ok(())
    }

    fn count_text(&mut self, bytes: usize) -> std::result::Result<(), String> {
        self.text += bytes;
        if self.text > MAX_TEXT {
            return Err("the paths and attributes of the image take too much memory".to_owned());
        }
        Ok(())
    }

    fn inode_of(&mut self, entry: &Entry, kind: Kind) -> std::result::Result<Inode, String> {
        let id = |v: u64| u32::try_from(v).map_err(|_| "invalid owner".to_owned());
        // The only attribute mke2fs takes from an archive. The others are bookkeeping of overlayfs, labels of the
        // machine the image was built on, and user.*, which hardly any image has.
        let mut capability = None;
        if let Kind::File { .. } = kind
            && let Some((_, value)) = entry.xattrs.iter().rfind(|(name, _)| name == "security.capability")
        {
            // The sizes of the three versions there are. Linux would not set anything else.
            if !matches!(value.len(), 12 | 20 | 24) {
                return Err("invalid file capabilities".to_owned());
            }
            capability = Some(value.clone());
        }
        let target = if let Kind::Symlink(target) = &kind {
            target.len()
        } else {
            0
        };
        self.count_text(target + capability.as_ref().map_or(0, Vec::len))?;
        Ok(Inode {
            kind,
            mode: entry.mode & 0o7777,
            uid: id(entry.uid)?,
            gid: id(entry.gid)?,
            mtime: entry.mtime,
            capability,
        })
    }

    /// Removes everything in `dir` that layers below `layer` put there, except directories that hold something newer.
    fn prune(&mut self, dir: NodeId, layer: usize) {
        // Every directory comes before what is in it, so backwards the children are done first.
        let mut below = vec![dir];
        let mut next = 0;
        while next < below.len() {
            below.extend(self.nodes[below[next]].children.values());
            next += 1;
        }
        for &node in below[1..].iter().rev() {
            if self.nodes[node].layer < layer && self.nodes[node].children.is_empty() {
                let parent = self.nodes[node].parent;
                let name = std::mem::take(&mut self.nodes[node].name);
                self.nodes[parent].children.remove(&name);
            }
        }
    }

    fn make_directory(&mut self, path: &[u8], layer: usize) -> std::result::Result<NodeId, String> {
        self.walk(ROOT, path, Some(layer), &mut 0)?
            .ok_or_else(|| "its directory cannot be made".to_owned())
    }

    /// Looks up the directory `path`, from `at` if it is relative, following the image's symlinks. With `create`,
    /// missing directories are made, as part of that layer; without it, `None` says that there is no such directory.
    fn walk(
        &mut self,
        at: NodeId,
        path: &[u8],
        create: Option<usize>,
        links: &mut usize,
    ) -> std::result::Result<Option<NodeId>, String> {
        let mut at = if path.starts_with(b"/") { ROOT } else { at };
        for part in path.split(|&b| b == b'/') {
            match part {
                b"" | b"." => continue,
                b".." => {
                    at = self.nodes[at].parent;
                    continue;
                }
                _ => {}
            }
            let mut next = match (self.nodes[at].children.get(part), create) {
                (Some(&next), _) => next,
                (None, None) => return Ok(None),
                (None, Some(layer)) => {
                    self.inodes.push(Inode::directory(0o755));
                    self.put(at, part.to_vec(), self.inodes.len() - 1, layer)?;
                    self.nodes.len() - 1
                }
            };
            if let Kind::Symlink(target) = &self.inodes[self.nodes[next].inode].kind {
                *links += 1;
                if *links > MAX_SYMLINKS {
                    return Err("too many levels of symbolic links".to_owned());
                }
                let target = target.clone();
                match self.walk(at, &target, create, links)? {
                    Some(resolved) => next = resolved,
                    None => return Ok(None),
                }
            }
            if !self.is_dir(next) {
                return match create {
                    None => Ok(None),
                    Some(_) => Err("a part of its path is not a directory".to_owned()),
                };
            }
            at = next;
        }
        Ok(Some(at))
    }

    /// Whether the program `name` is in one of the directories of `search`, the value of a `PATH`, as `moat-init` finds
    /// it: a file that somebody may execute, and no directory that is relative or has `..` in it.
    pub fn has_program(&mut self, search: &str, name: &str) -> bool {
        search
            .split(':')
            .filter(|dir| dir.starts_with('/') && !dir.split('/').any(|part| part == ".."))
            .any(|dir| {
                let file = self.file(format!("{dir}/{name}").into_bytes());
                file.is_some_and(|file| file.mode & 0o111 != 0)
            })
    }

    /// The ordinary file at `path`, also if that is a symlink to it. `None` if there is something else, or nothing.
    fn file(&mut self, mut path: Vec<u8>) -> Option<&Inode> {
        let (mut at, mut links) = (ROOT, 0);
        loop {
            // With the slash, because a link can lead to the root of the image.
            let start = path.iter().rposition(|&b| b == b'/').map_or(0, |slash| slash + 1);
            at = self.walk(at, &path[..start], None, &mut links).ok()??;
            let node = *self.nodes[at].children.get(&path[start..])?;
            let inode = self.nodes[node].inode;
            match &self.inodes[inode].kind {
                Kind::File { .. } => return Some(&self.inodes[inode]),
                Kind::Symlink(target) if links < MAX_SYMLINKS => {
                    links += 1;
                    path = target.clone();
                }
                _ => return None,
            }
        }
    }

    /// Makes sure there is something at `path`: a directory with `mode`, unless the image has something there.
    pub fn add_directory(&mut self, path: &str, mode: u32) -> Result<()> {
        self.add(path, |tree, dir, name| {
            if !tree.nodes[dir].children.contains_key(&name) {
                tree.inodes.push(Inode::directory(mode));
                tree.put(dir, name, tree.inodes.len() - 1, ADDED)?;
            }
            Ok(())
        })
    }

    /// Puts a file of this machine at `path`, owned by root, instead of what the image has there.
    pub fn add_file(&mut self, path: &str, host: PathBuf, size: u64, mode: u32) -> Result<()> {
        let kind = Kind::File {
            size,
            content: Content::Host(host),
        };
        self.add(path, |tree, dir, name| {
            tree.inodes.push(Inode::root_owned(kind, mode));
            tree.put(dir, name, tree.inodes.len() - 1, ADDED)
        })
    }

    fn add(
        &mut self,
        path: &str,
        put: impl FnOnce(&mut Self, NodeId, Vec<u8>) -> std::result::Result<(), String>,
    ) -> Result<()> {
        let bad = |e| Error::Image(format!("{path:?}: {e}"));
        // The root is always there.
        if let Some((parent, name)) = split(&clean(path.as_bytes()).map_err(bad)?) {
            let dir = self.make_directory(&parent, ADDED).map_err(bad)?;
            put(self, dir, name).map_err(bad)?;
        }
        Ok(())
    }

    /// All paths, relative to the root, with their inodes: directories before what is in them, names in order. The
    /// root is the first and its path is empty.
    pub fn paths(&self) -> Vec<(Vec<u8>, InodeId)> {
        let mut out = Vec::new();
        let mut todo = vec![(Vec::new(), ROOT)];
        while let Some((path, node)) = todo.pop() {
            let node = &self.nodes[node];
            for (name, &child) in node.children.iter().rev() {
                let mut path = path.clone();
                if !path.is_empty() {
                    path.push(b'/');
                }
                path.extend_from_slice(name);
                todo.push((path, child));
            }
            out.push((path, node.inode));
        }
        out
    }

    pub fn inode(&self, id: InodeId) -> &Inode {
        &self.inodes[id]
    }
}

/// Makes an entry's name an absolute path without `.`, `..` and double slashes. `..` ends at the root.
fn clean(path: &[u8]) -> std::result::Result<Vec<u8>, String> {
    if path.len() >= MAX_PATH {
        return Err("the path is too long".to_owned());
    }
    if path.contains(&0) {
        return Err("the path contains a NUL byte".to_owned());
    }
    let mut parts = Vec::new();
    for part in path.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let mut out = Vec::with_capacity(path.len() + 1);
    for part in parts {
        out.push(b'/');
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// Splits a clean path into the directory and the name; `None` for the root.
fn split(path: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let slash = path.iter().rposition(|&b| b == b'/')?;
    Some((path[..slash].to_vec(), path[slash + 1..].to_vec()))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::archive::tests::{pax, raw};

    /// One entry of a layer in a test.
    pub enum Entry<'a> {
        Dir(&'a str, u32),
        File(&'a str, &'a str),
        Symlink(&'a str, &'a str),
        Hardlink(&'a str, &'a str),
        Device(&'a str),
        Capability(&'a str, &'a [u8]),
    }
    use Entry::*;

    /// A tar archive with `entries`. Names are written as they are, also those the `tar` crate would refuse.
    pub fn archive(entries: &[Entry]) -> Vec<u8> {
        let mut out = tar::Builder::new(Vec::new());
        for entry in entries {
            let (name, kind, link, mode, data) = match entry {
                Dir(name, mode) => (*name, EntryType::Directory, "", *mode, ""),
                File(name, data) => (*name, EntryType::Regular, "", 0o644, *data),
                Symlink(name, target) => (*name, EntryType::Symlink, *target, 0o777, ""),
                Hardlink(name, target) => (*name, EntryType::Link, *target, 0o644, ""),
                Device(name) => (*name, EntryType::Char, "", 0o666, ""),
                Capability(name, value) => {
                    out.append_pax_extensions([("SCHILY.xattr.security.capability", *value)])
                        .expect("append");
                    (*name, EntryType::Regular, "", 0o4755, "")
                }
            };
            let mut header = tar::Header::new_ustar();
            header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            header.as_mut_bytes()[157..157 + link.len()].copy_from_slice(link.as_bytes());
            header.set_entry_type(kind);
            header.set_mode(mode);
            header.set_uid(12);
            header.set_gid(34);
            header.set_mtime(1_000_000);
            header.set_size(data.len() as u64);
            if kind == EntryType::Char {
                header.set_device_major(1).expect("major");
                header.set_device_minor(3).expect("minor");
            }
            header.set_cksum();
            out.append(&header, data.as_bytes()).expect("append");
        }
        out.into_inner().expect("finish")
    }

    pub fn flatten(layers: &[&[Entry]]) -> Result<Tree> {
        let mut tree = Tree::default();
        for (number, entries) in layers.iter().enumerate() {
            tree.apply(number, &archive(entries)[..])?;
        }
        Ok(tree)
    }

    /// The tree as text: `path/`, `path=layer.entry`, `path->target`.
    fn listing(tree: &Tree) -> String {
        let mut out = Vec::new();
        for (path, id) in &tree.paths()[1..] {
            let path = String::from_utf8_lossy(path);
            out.push(match &tree.inode(*id).kind {
                Kind::Directory => format!("{path}/"),
                Kind::File {
                    content: Content::Layer { layer, entry },
                    ..
                } => format!("{path}={layer}.{entry}"),
                Kind::File { .. } => format!("{path}=host"),
                Kind::Symlink(target) => format!("{path}->{}", String::from_utf8_lossy(target)),
                _ => format!("{path}*"),
            });
        }
        out.join(" ")
    }

    #[test]
    fn layers_add_up() {
        let cases: &[(&str, &[&[Entry]], &str)] = &[
            ("nothing", &[&[]], ""),
            ("missing parents are made", &[&[File("a/b/c", "")]], "a/ a/b/ a/b/c=0.0"),
            (
                "a file replaces a file",
                &[&[File("f", "1")], &[File("./f", "2")]],
                "f=1.0",
            ),
            (
                "a directory over a directory keeps its content",
                &[&[File("d/f", "")], &[Dir("d", 0o700)]],
                "d/ d/f=0.0",
            ),
            (
                "a file replaces a directory",
                &[&[File("d/f", "")], &[File("d", "")]],
                "d=1.0",
            ),
            (
                "a directory replaces a symlink",
                &[&[Symlink("d", "/x")], &[Dir("d", 0o755)]],
                "d/",
            ),
            (
                "a whiteout deletes",
                &[&[File("d/a", ""), File("d/b/c", "")], &[File("d/.wh.b", "")]],
                "d/ d/a=0.0",
            ),
            (
                "a whiteout leaves its own layer alone",
                &[&[File("d/a", "")], &[File("d/a", ""), File("d/.wh.a", "")]],
                "d/ d/a=1.0",
            ),
            (
                "an opaque directory hides lower layers",
                &[
                    &[File("d/a", ""), File("d/e/b", ""), File("d/e/x", "")],
                    &[File("d/e/c", ""), File("d/.wh..wh..opq", "")],
                ],
                "d/ d/e/ d/e/c=1.0",
            ),
            (
                "a whiteout of nothing",
                &[&[File("no/.wh.thing", ""), File(".wh..wh.plnk", "")]],
                "",
            ),
            (
                "parents are looked up through symlinks",
                &[
                    &[Dir("usr/bin", 0o755), Symlink("bin", "usr/bin")],
                    &[File("bin/sh", "")],
                ],
                "bin->usr/bin usr/ usr/bin/ usr/bin/sh=1.0",
            ),
            (
                "a whiteout goes through symlinks",
                &[
                    &[File("usr/bin/sh", ""), Symlink("bin", "/usr/bin")],
                    &[File("bin/.wh.sh", "")],
                ],
                "bin->/usr/bin usr/ usr/bin/",
            ),
            (
                "a hard link survives its target",
                &[&[File("a", ""), Hardlink("b", "a")], &[File("a", "")]],
                "a=1.0 b=0.0",
            ),
            (
                "names cannot leave the root",
                &[&[File("../../etc/passwd", ""), File("/x/../../y", "")]],
                "etc/ etc/passwd=0.0 y=0.1",
            ),
            (
                "symlinks cannot leave the root",
                &[&[
                    Symlink("up", "../../.."),
                    Symlink("abs", "/"),
                    File("up/a", ""),
                    File("abs/b", ""),
                ]],
                "a=0.2 abs->/ b=0.3 up->../../..",
            ),
            (
                "a symlink to a missing directory makes it inside",
                &[&[Symlink("l", "/etc/cron.d"), File("l/job", "")]],
                "etc/ etc/cron.d/ etc/cron.d/job=0.1 l->/etc/cron.d",
            ),
        ];
        for (name, layers, want) in cases {
            let tree = flatten(layers).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(listing(&tree), *want, "{name}");
        }
    }

    #[test]
    fn refused() {
        let cases: &[(&str, &[Entry])] = &[
            ("symlink loop", &[Symlink("a", "b"), Symlink("b", "a"), File("a/x", "")]),
            ("symlink to itself", &[Symlink("a", "a/a"), File("a/x", "")]),
            ("file as a directory", &[File("a", ""), File("a/b", "")]),
            ("hard link to nothing", &[Hardlink("a", "b")]),
            ("hard link to a directory", &[Dir("d", 0o755), Hardlink("a", "d")]),
            ("hard link to the root", &[Hardlink("a", "/")]),
            ("empty symlink", &[Symlink("a", "")]),
            ("capabilities that are none", &[Capability("a", b"\x01\0\0\x02")]),
        ];
        for (name, entries) in cases {
            assert!(flatten(&[entries]).is_err(), "{name} must be refused");
        }
        let whole = archive(&[File("a", "content")]);
        assert!(Tree::default().apply(0, &whole[..515]).is_err(), "a cut-off archive");
        assert!(Tree::default().apply(0, &[7; 1024][..]).is_err(), "not an archive");
    }

    #[test]
    fn programs_are_found_as_the_guest_finds_them() {
        // The only files that somebody may execute are those with capabilities.
        let program = |name| Capability(name, b"\x01\0\0\x02\0\x20\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
        let mut tree = flatten(&[
            &[
                program("usr/lib/node_modules/npm/bin/npm-cli.js"),
                Symlink("usr/bin/npm", "../lib/node_modules/npm/bin/npm-cli.js"),
                Symlink("bin", "usr/bin"),
                program("usr/bin/old"),
                program("usr/bin/dir/x"),
                File("usr/bin/text", ""),
                Symlink("usr/bin/nowhere", "/opt/nothing"),
                Symlink("usr/bin/loop", "loop"),
                Symlink("usr/bin/slash", "npm/"),
            ],
            &[
                File("usr/bin/.wh.old", ""),
                program("opt/tool"),
                Symlink("usr/bin/tool", "/opt/tool"),
                program("top"),
                Symlink("usr/bin/top", "/top"),
            ],
        ])
        .expect("a tree");
        for (search, name, want) in [
            ("/usr/bin", "npm", true),
            ("/nothing:/bin", "npm", true),
            ("/usr/bin/", "tool", true),
            ("/usr/bin", "top", true),
            ("/", "top", true),
            ("/usr/bin", "old", false),
            ("/usr/bin", "dir", false),
            ("/usr/bin", "text", false),
            ("/usr/bin", "nowhere", false),
            ("/usr/bin", "loop", false),
            ("/usr/bin", "slash", false),
            ("/usr/bin", "", false),
            // The guest does not look there.
            ("usr/bin", "npm", false),
            ("/opt/../usr/bin", "npm", false),
            ("", "top", false),
        ] {
            assert_eq!(tree.has_program(search, name), want, "{name} in {search:?}");
        }
    }

    /// Short names in the archive that lead through symlinks to long paths.
    #[test]
    fn deep_paths_are_bounded() {
        let parts = ["d".repeat(200), "e".repeat(200)].join("/");
        let mut archive = raw(EntryType::Directory, "l0", 0, b"");
        for i in 1..=20 {
            archive.extend(pax(&[("linkpath", format!("l{}/{parts}", i - 1).as_bytes())]));
            archive.extend(raw(EntryType::Symlink, &format!("l{i}"), 0, b""));
            archive.extend(raw(EntryType::Regular, &format!("l{i}/f"), 0, b""));
        }
        let mut tree = Tree::default();
        let error = tree.apply(0, &archive[..]).expect_err("too deep").to_string();
        assert!(error.contains("l11/f: the path is too long"), "{error}");
        assert!(tree.paths().iter().all(|(path, _)| path.len() < MAX_PATH));
        assert!(tree.count_text(MAX_TEXT).is_err());
    }

    #[test]
    fn metadata() {
        let capability = b"\x01\0\0\x02\0\x20\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let tree = flatten(&[&[Capability("ping", capability)]]).expect("valid");
        let inode = tree.inode(tree.paths()[1].1);
        assert_eq!(
            (inode.mode, inode.uid, inode.gid, inode.mtime),
            (0o4755, 12, 34, 1_000_000)
        );
        assert_eq!(inode.capability.as_deref(), Some(&capability[..]));
    }

    #[test]
    fn additions() {
        let mut tree = flatten(&[&[
            Symlink("sbin", "usr/sbin"),
            File("usr/sbin/moat-init", "evil"),
            File("tmp", ""),
        ]])
        .expect("valid");
        tree.add_file("/sbin/moat-init", "/host/init".into(), 1, 0o755)
            .expect("add");
        tree.add_directory("/tmp", 0o1777).expect("add");
        tree.add_directory("/proc", 0o555).expect("add");
        tree.add_directory("", 0o755).expect("the root is there");
        assert_eq!(
            listing(&tree),
            "proc/ sbin->usr/sbin tmp=0.2 usr/ usr/sbin/ usr/sbin/moat-init=host"
        );
    }
}
