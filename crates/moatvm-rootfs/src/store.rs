use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::disk;
use crate::error::Context;
use crate::layer::{self, Bounded};
use crate::manifest::{self, MAX_CONFIG, RunConfig};
use crate::source::{self, Source};
use crate::tree::{InodeId, Kind, Tree};
use crate::{Digest, Reference, Result, pack};

/// Part of every cache key. Raise it when a change to this crate changes the file systems it makes.
const FORMAT: u32 = 2;
/// Where the init process goes in every file system.
const INIT_PATH: &str = "/sbin/moat-init";
/// Images that unpack to more than this are refused.
const MAX_UNPACKED: u64 = 64 << 30;
const BLOCK: u64 = 4096;
/// The free space that gets one more inode, as mke2fs has it by default.
const BYTES_PER_INODE: u64 = 16 << 10;

/// Where a [`Store`] keeps its files and what it puts into every image.
#[derive(Clone, Debug)]
pub struct StoreConfig {
    /// The store's directory. On Btrfs or XFS copies cost nothing.
    pub dir: PathBuf,
    /// The init process: a static Linux binary on this machine.
    pub init: PathBuf,
    /// The program that makes the file systems, from e2fsprogs 1.47.4 or newer and with libarchive: `make mke2fs`.
    pub mke2fs: PathBuf,
    /// The free space in every file system, in bytes. It takes space on the host only once a guest writes it.
    pub free_space: u64,
}

impl StoreConfig {
    /// A store in `dir` with the init process `init` and 10 GiB of free space.
    pub fn new(dir: impl Into<PathBuf>, init: impl Into<PathBuf>, mke2fs: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            init: init.into(),
            mke2fs: mke2fs.into(),
            free_space: 10 << 30,
        }
    }
}

/// Converts images and keeps the results. Several processes can use one directory at the same time.
#[derive(Debug)]
pub struct Store {
    config: StoreConfig,
    init: Digest,
    init_size: u64,
}

/// An image as a file system.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Image {
    /// The digest of the manifest or index the reference pointed to.
    pub digest: Digest,
    /// How the image wants to be run.
    pub config: RunConfig,
    /// The size of the file system in bytes.
    pub size: u64,
    /// The file system. It is shared and read-only: boot a copy.
    #[serde(skip)]
    path: PathBuf,
}

impl Image {
    /// Makes a copy of the file system for one session. `path` must not exist.
    pub fn clone_to(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        disk::clone_file(&self.path, path).context(|| format!("copy {} to {}", self.path.display(), path.display()))
    }
}

impl Store {
    /// Opens the store and makes its directory if there is none.
    pub fn open(config: StoreConfig) -> Result<Self> {
        disk::check()?;
        let what = || format!("read the init process {}", config.init.display());
        let (init, init_size) = File::open(&config.init).and_then(Digest::of_reader).context(what)?;
        for dir in ["images", "tmp"] {
            let dir = config.dir.join(dir);
            fs::create_dir_all(&dir).context(|| format!("create {}", dir.display()))?;
        }
        remove_leftovers(&config.dir.join("tmp"));
        Ok(Self {
            config,
            init,
            init_size,
        })
    }

    /// The file system for `reference`, made now unless the store has it. If the reference has a digest and the store
    /// has the image, no request is made.
    pub fn get(&self, reference: &Reference) -> Result<Image> {
        if let Reference::Registry {
            digest: Some(digest), ..
        } = reference
            && let Some(image) = self.cached(digest)?
        {
            return Ok(image);
        }
        let source = Source::new(reference)?;
        let (digest, top) = source.top()?;
        if let Some(image) = self.cached(&digest)? {
            return Ok(image);
        }
        self.convert(&source, digest, top)
    }

    fn key(&self, digest: &Digest) -> Digest {
        let free = self.config.free_space;
        Digest::of(format!("moat-rootfs/{FORMAT}\n{digest}\n{}\n{free}\n", self.init).as_bytes())
    }

    /// The image, if the store has it whole. What a crash or a full disk damaged is made again.
    fn cached(&self, digest: &Digest) -> Result<Option<Image>> {
        let dir = self.config.dir.join("images").join(self.key(digest).hex());
        let info = dir.join("image.json");
        let what = || format!("read {}", info.display());
        let bytes = match fs::read(&info) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other.context(what)?,
        };
        let Ok(mut image) = serde_json::from_slice::<Image>(&bytes) else {
            return Ok(None);
        };
        image.path = dir.join("rootfs.ext4");
        let whole = fs::metadata(&image.path).is_ok_and(|m| m.len() == image.size);
        Ok(whole.then_some(image))
    }

    fn convert(&self, source: &Source, digest: Digest, top: manifest::Manifest) -> Result<Image> {
        let key = self.key(&digest);
        let work = tempfile::Builder::new()
            .prefix(&key.hex()[..12])
            .tempdir_in(self.config.dir.join("tmp"))
            .context(|| "create a temporary directory".to_owned())?;
        let make = |name: &str| {
            let dir = work.path().join(name);
            fs::create_dir(&dir)
                .context(|| format!("create {}", dir.display()))
                .map(|()| dir)
        };
        let (blobs, out) = (make("layers")?, make("image")?);

        let (config, layers) = source.image(top)?;
        let config = manifest::parse_config(&source.small_blob(&config, MAX_CONFIG)?)?;
        let layers = source::download(source, &layers, &blobs)?;

        let mut tree = Tree::default();
        let mut left = MAX_UNPACKED;
        for (number, blob) in layers.iter().enumerate() {
            let inner = layer::open(blob).context(|| format!("open layer {number}"))?;
            tree.apply(number, Bounded { inner, left: &mut left })?;
        }
        self.add_ours(&mut tree, &config)?;

        let (size, inodes) = dimensions(&tree, self.config.free_space);
        let rootfs = out.join("rootfs.ext4");
        disk::make_ext4(&self.config.mke2fs, &rootfs, size, inodes, &key.hex()[..32], |out| {
            pack::write(&tree, &layers, out)
        })?;
        let mut image = Image {
            digest,
            config,
            size,
            path: PathBuf::new(),
        };
        let images = self.config.dir.join("images");
        let dir = images.join(key.hex());
        let write = || -> io::Result<()> {
            let mut permissions = fs::metadata(&rootfs)?.permissions();
            permissions.set_readonly(true);
            fs::set_permissions(&rootfs, permissions)?;
            let info = out.join("image.json");
            fs::write(&info, serde_json::to_vec_pretty(&image)?)?;
            // Everything has to be on the disk before the rename is, or a power failure leaves a damaged image.
            for path in [&rootfs, &info, &out] {
                File::open(path)?.sync_all()?;
            }
            Ok(())
        };
        let what = || "publish the image".to_owned();
        write().context(what)?;
        if fs::rename(&out, &dir).is_err() {
            // Another process was faster, with the same result, or there is a damaged one.
            if let Some(image) = self.cached(&image.digest)? {
                return Ok(image);
            }
            let damaged = work.path().join("damaged");
            fs::rename(&dir, damaged)
                .and_then(|()| fs::rename(&out, &dir))
                .context(what)?;
        }
        File::open(&images).and_then(|d| d.sync_all()).context(what)?;
        image.path = dir.join("rootfs.ext4");
        Ok(image)
    }

    /// Adds the init process, and the directories that it and the image's configuration count on.
    fn add_ours(&self, tree: &mut Tree, config: &RunConfig) -> Result<()> {
        for (path, mode) in [
            ("/dev", 0o755),
            ("/proc", 0o555),
            ("/sys", 0o555),
            ("/run", 0o755),
            ("/tmp", 0o1777),
            (config.working_dir.as_str(), 0o755),
        ] {
            tree.add_directory(path, mode)?;
        }
        tree.add_file(INIT_PATH, self.config.init.clone(), self.init_size, 0o755)
    }
}

/// The size in bytes and the number of inodes of the file system for `tree`.
fn dimensions(tree: &Tree, free_space: u64) -> (u64, u64) {
    let (mut inodes, mut data) = (0, 0);
    let mut seen = std::collections::HashSet::<InodeId>::new();
    for (_, id) in tree.paths() {
        if !seen.insert(id) {
            continue;
        }
        inodes += 1;
        data += match &tree.inode(id).kind {
            Kind::File { size, .. } => size.next_multiple_of(BLOCK),
            // A block each. Directories with many entries take more, which the five percent below cover.
            Kind::Directory | Kind::Symlink(_) => BLOCK,
            _ => 0,
        };
    }
    let inodes = inodes + free_space / BYTES_PER_INODE;
    // Bitmaps and group descriptors, and 256 bytes for every inode.
    let size = data + data / 20 + inodes * 256 + free_space + (16 << 20);
    (size.next_multiple_of(1 << 20), inodes)
}

/// Removes what crashed conversions left behind. A day is longer than any conversion takes, so nothing is removed
/// that another process still works on.
fn remove_leftovers(tmp: &Path) {
    let Ok(entries) = fs::read_dir(tmp) else { return };
    for entry in entries.flatten() {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| SystemTime::now().duration_since(t).unwrap_or_default() > Duration::from_secs(86_400));
        if old {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::Command;
    use std::sync::{Arc, Mutex};

    use tar::EntryType;

    use super::*;
    use crate::archive::tests::{pax, raw};
    use crate::tree::tests::{Entry::*, archive};

    /// An OCI layout with one image of two layers.
    fn layout(dir: &Path) {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&archive(&[
            File("bin/tool", "new"),
            Symlink("escape", "/../../../tmp"),
            Device("null"),
            Capability("ping", b"\x01\0\0\x02\0\x20\0\0\0\0\0\0\0\0\0\0\0\0\0\0"),
        ]))
        .expect("compress");
        let base = archive(&[
            Dir("bin", 0o755),
            File("bin/tool", "old"),
            Hardlink("bin/alias", "bin/tool"),
        ]);
        layout_of(dir, &[&base, &gz.finish().expect("compress")]);
    }

    fn layout_of(dir: &Path, layers: &[&[u8]]) {
        let blobs = dir.join("blobs/sha256");
        fs::create_dir_all(&blobs).expect("create");
        let add = |bytes: &[u8]| {
            let digest = Digest::of(bytes);
            fs::write(blobs.join(digest.hex()), bytes).expect("write");
            format!(r#""digest":"{digest}","size":{}"#, bytes.len())
        };
        let layers: Vec<_> = layers.iter().map(|layer| format!("{{{}}}", add(layer))).collect();
        let config =
            add(br#"{"os":"linux","architecture":"amd64","config":{"Cmd":["tool"],"WorkingDir":"/work/here"}}"#);
        let manifest = add(format!(r#"{{"config":{{{config}}},"layers":[{}]}}"#, layers.join(",")).as_bytes());
        let index = add(format!(
            r#"{{"manifests":[{{{manifest},"platform":{{"os":"linux","architecture":"amd64"}}}}]}}"#
        )
        .as_bytes());
        fs::write(dir.join("index.json"), format!(r#"{{"manifests":[{{{index}}}]}}"#)).expect("write");
    }

    /// The pinned mke2fs. `make test` builds it.
    fn mke2fs() -> PathBuf {
        let dir = std::env::var_os("MOAT_TEST_ARTIFACTS").map_or_else(
            || PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".cache/moat/artifacts"),
            PathBuf::from,
        );
        let path = dir.join("mke2fs");
        assert!(path.exists(), "{} is missing: run `make mke2fs`", path.display());
        path
    }

    fn store(dir: &Path) -> Store {
        let init = dir.join("init");
        fs::write(&init, "the init process").expect("write");
        let mut config = StoreConfig::new(dir.join("store"), init, mke2fs());
        config.free_space = 32 << 20;
        Store::open(config).expect("open the store")
    }

    /// Debian leaves the directories of the administrator's commands out of a normal user's PATH.
    fn tool(name: &str) -> Command {
        let mut path = std::env::var_os("PATH").unwrap_or_default();
        path.push(":/usr/sbin:/sbin");
        let mut command = Command::new(name);
        command.env("PATH", path);
        command
    }

    /// What debugfs says about a file system, without mounting it.
    fn debugfs(image: &Path, command: &str) -> String {
        let output = tool("debugfs")
            .arg("-R")
            .arg(command)
            .arg(image)
            .output()
            .expect("run debugfs");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    #[test]
    fn image_from_layout() {
        let dir = tempfile::tempdir().expect("temporary directory");
        layout(&dir.path().join("layout"));
        let store = store(dir.path());
        let reference = Reference::Layout(dir.path().join("layout"));
        let image = store.get(&reference).expect("convert");
        assert_eq!(image.config.cmd, ["tool"]);

        let copy = dir.path().join("copy.ext4");
        image.clone_to(&copy).expect("copy");
        assert_eq!(fs::metadata(&copy).expect("metadata").len(), image.size);
        for (path, want) in [
            ("/bin/tool", "new"),
            ("/bin/alias", "old"),
            ("/sbin/moat-init", "the init process"),
        ] {
            assert_eq!(debugfs(&copy, &format!("cat {path}")), want, "{path}");
        }
        let stat = |path: &str| debugfs(&copy, &format!("stat {path}"));
        assert!(stat("/escape").contains("/../../../tmp"), "{}", stat("/escape"));
        assert!(stat("/work/here").contains("Type: directory"));
        assert!(stat("/tmp").contains("Mode:  01777"), "{}", stat("/tmp"));
        let tool = stat("/bin/tool");
        assert!(tool.contains("User:    12   Group:    34"), "{tool}");
        assert!(stat("/null").contains("Type: character special"));
        assert!(stat("/null").contains("01:03"), "{}", stat("/null"));
        assert!(stat("/ping").contains("security.capability"), "{}", stat("/ping"));
        assert!(stat("/ping").contains("Mode:  04755"));
        assert!(stat("/sbin/moat-init").contains("User:     0   Group:     0"));

        // The second time nothing is converted: the blobs are not even there any more.
        fs::remove_dir_all(dir.path().join("layout/blobs")).expect("remove");
        assert_eq!(store.get(&reference).expect("cached").path, image.path);
        assert_eq!(
            fs::read_dir(dir.path().join("store/tmp")).expect("list").count(),
            0,
            "leftovers"
        );
    }

    /// Whether the file system is sound, by e2fsck.
    fn assert_sound(image: &Path) {
        let output = tool("e2fsck").arg("-fn").arg(image).output().expect("run e2fsck");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    }

    /// What an image can have in it to confuse the program that makes the file system.
    #[test]
    fn odd_images_become_sound_file_systems() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let deep = vec!["d".repeat(200); 20].join("/");
        let mut layer = [
            pax(&[("path", deep.as_bytes()), ("uid", b"3000000")]),
            raw(EntryType::Regular, "", 3, b"abc"),
            pax(&[("path", b"not\xffutf8\n\x1b]0;x\x07")]),
            raw(EntryType::Regular, "", 1, b"x"),
            pax(&[("path", "n".repeat(255).as_bytes())]),
            raw(EntryType::Regular, "", 1, b"y"),
            raw(EntryType::Regular, "-F", 1, b"z"),
            raw(EntryType::Fifo, "fifo", 0, b""),
        ]
        .concat();
        for length in [59, 60, 1023, 1024, 1025, 4095] {
            layer.extend(pax(&[("linkpath", "t".repeat(length).as_bytes())]));
            layer.extend(raw(EntryType::Symlink, &format!("link{length}"), 0, b""));
        }
        layer.extend(archive(&[
            Dir("lost+found", 0o755),
            File("lost+found/kept", "kept"),
            Symlink("etc", "/proc/self/root/etc"),
            File("etc/passwd", "of the image"),
        ]));
        layout_of(&dir.path().join("layout"), &[&layer]);
        let image = store(dir.path())
            .get(&Reference::Layout(dir.path().join("layout")))
            .expect("convert");
        assert_sound(&image.path);
        for (path, want) in [
            (&deep[..], "abc"),
            (&"n".repeat(255), "y"),
            ("-F", "z"),
            ("lost+found/kept", "kept"),
            ("proc/self/root/etc/passwd", "of the image"),
        ] {
            assert_eq!(debugfs(&image.path, &format!("cat /{path}")), want, "{path}");
        }
        let owner = debugfs(&image.path, &format!("stat /{deep}"));
        assert!(owner.contains("User: 3000000"), "{owner}");
        let root = debugfs(&image.path, "ls -p /");
        assert!(root.contains("/not\u{fffd}utf8\n\x1b]0;x\x07/1/"), "{root:?}");
        for length in [59, 60, 1023, 1024, 1025, 4095] {
            let link = debugfs(&image.path, &format!("stat /link{length}"));
            assert!(link.contains(&format!("Size: {length}")), "{link}");
        }
    }

    #[test]
    fn a_damaged_image_is_made_again() {
        let dir = tempfile::tempdir().expect("temporary directory");
        layout(&dir.path().join("layout"));
        let store = store(dir.path());
        let reference = Reference::Layout(dir.path().join("layout"));
        let path = store.get(&reference).expect("convert").path;
        let info = path.with_file_name("image.json");
        let whole = fs::read(&info).expect("read");
        for (name, damage) in [
            (
                "empty description",
                (|info, _| fs::write(info, "")) as fn(&Path, &Path) -> _,
            ),
            ("no file system", |_, rootfs| fs::remove_file(rootfs)),
            ("short file system", |_, rootfs| {
                fs::remove_file(rootfs)?;
                fs::write(rootfs, "short")
            }),
        ] {
            damage(&info, &path).unwrap_or_else(|e| panic!("{name}: {e}"));
            let image = store.get(&reference).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(image.path, path, "{name}");
            assert_eq!(debugfs(&path, "cat /bin/tool"), "new", "{name}");
            assert_eq!(fs::read(&info).expect("read"), whole, "{name}");
        }
    }

    #[test]
    fn changed_blobs_are_refused() {
        for (name, change) in [
            ("one byte", (|b: &mut Vec<u8>| b[0] ^= 1) as fn(&mut Vec<u8>)),
            ("longer", |b| b.push(0)),
            ("shorter", |b| b.truncate(b.len() - 1)),
        ] {
            let dir = tempfile::tempdir().expect("temporary directory");
            let layout_dir = dir.path().join("layout");
            layout(&layout_dir);
            let source = Source::Layout(layout_dir.clone());
            let (_, top) = source.top().expect("index");
            let (_, layers) = source.image(top).expect("manifest");
            let blob = layout_dir.join("blobs/sha256").join(layers[1].digest.hex());
            let mut bytes = fs::read(&blob).expect("read");
            change(&mut bytes);
            fs::write(&blob, bytes).expect("write");
            let result = store(dir.path()).get(&Reference::Layout(layout_dir));
            assert!(result.is_err(), "{name}: a changed layer was accepted");
        }
    }

    /// A registry that serves a layout and wants an anonymous token. Returns its address and the paths asked for.
    fn registry(layout: PathBuf) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let address = listener.local_addr().expect("address").to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (log, host) = (seen.clone(), address.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (layout, log, host) = (layout.clone(), log.clone(), host.clone());
                std::thread::spawn(move || serve(stream, &layout, &log, &host));
            }
        });
        (address, seen)
    }

    fn serve(mut stream: TcpStream, layout: &Path, log: &Mutex<Vec<String>>, host: &str) {
        let mut lines = BufReader::new(stream.try_clone().expect("clone"))
            .lines()
            .map_while(io::Result::ok);
        while let Some(request) = lines.next() {
            let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
            let headers: Vec<_> = lines.by_ref().take_while(|l| !l.is_empty()).collect();
            log.lock().expect("lock").push(path.clone());
            let signed_in = headers
                .iter()
                .any(|h| h.eq_ignore_ascii_case("authorization: bearer secret"));
            let name = path.rsplit('/').next().unwrap_or_default();
            let (status, extra, body) = if path.starts_with("/token?") {
                ("200 OK", String::new(), br#"{"token":"secret"}"#.to_vec())
            } else if !signed_in {
                let challenge = format!("WWW-Authenticate: Bearer realm=\"http://{host}/token\",service=\"test\"\r\n");
                ("401 Unauthorized", challenge, Vec::new())
            } else {
                let file = match name.strip_prefix("sha256:") {
                    Some(hex) => layout.join("blobs/sha256").join(hex),
                    None => layout.join("index.json"),
                };
                match fs::read(file) {
                    Ok(body) => ("200 OK", String::new(), body),
                    Err(_) => ("404 Not Found", String::new(), Vec::new()),
                }
            };
            let head = format!("HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\n\r\n", body.len());
            if stream.write_all(&[head.as_bytes(), &body].concat()).is_err() {
                return;
            }
        }
    }

    /// The server announces a hundred bytes, sends one and keeps the connection open.
    #[test]
    fn a_download_that_stops_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let address = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
                .expect("answer");
            std::thread::sleep(Duration::from_secs(60));
        });
        let dir = tempfile::tempdir().expect("temporary directory");
        let started = std::time::Instant::now();
        let result = store(dir.path()).get(&format!("{address}/some/image:1").parse().expect("reference"));
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
    }

    #[test]
    fn image_from_registry() {
        let dir = tempfile::tempdir().expect("temporary directory");
        layout(&dir.path().join("layout"));
        let (address, seen) = registry(dir.path().join("layout"));
        let store = store(dir.path());
        let image = store
            .get(&format!("{address}/some/image:1").parse().expect("reference"))
            .expect("convert");
        assert_eq!(debugfs(&image.path, "cat /bin/tool"), "new");

        // Pinned by its digest, the image needs no registry any more.
        let requests = seen.lock().expect("lock").len();
        let pinned = format!("{address}/some/image@{}", image.digest)
            .parse()
            .expect("reference");
        assert_eq!(store.get(&pinned).expect("cached").path, image.path);
        assert_eq!(
            seen.lock().expect("lock").len(),
            requests,
            "a request for a cached image"
        );

        let missing = Digest::of(b"missing");
        let error = store
            .get(&format!("{address}/some/image@{missing}").parse().expect("reference"))
            .expect_err("there is no such image");
        assert!(matches!(error, crate::Error::Registry(_)), "{error}");
    }
}
