//! Files that come back from the VM besides the commits: build results, reports, screenshots.
//!
//! An attacker wrote them. `tar` in the VM packs them, and the host reads the archive only when it has all of it. Nothing
//! in it chooses where something goes: every file is made new, in a new directory, below a path that the user has named.
//! See `docs/output.md`.

mod stored;

use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufReader, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use moatvm_policy::MAX_OUTPUTS;
use moatvm_proto::host::{Dial, Guest, Limits};
use moatvm_proto::{Exec, commands_terminal, printable};
use moatvm_rootfs::archive::{Archive, Entry, EntryType};
use rustix::io::Errno;

pub use stored::{Pruned, Stored, all, prune};
pub(crate) use stored::{is_taken, sweep};

use crate::{Error, Result, state, workspace};

/// How much may come back unless the user says otherwise.
pub const MAX_BYTES: u64 = 1 << 30;
/// How many files and directories.
const MAX_FILES: u64 = if cfg!(test) { 1000 } else { 100_000 };
/// What an archive may have besides the content of the files, for each of [`MAX_FILES`]: headers and padding.
const HEADERS: u64 = 2048;
/// How long it may take to send [`MAX_BYTES`].
const TIME: Duration = Duration::from_secs(600);
/// The longest path. macOS has no longer ones.
const MAX_PATH: usize = 1024;
/// How many of the things that were left out are named, and how long each name may be.
const MAX_NOTES: usize = 20;
const MAX_NOTE: usize = 300;
/// How many directories for one session there can be.
const MAX_NAMES: u32 = 1000;

/// Packs the arguments, paths in the workspace, as far as they are there. The parent of each has to be in the workspace
/// as well: a link there could lead to the home directory. Without `tar` the shell says so, with exit code 127.
///
/// A path is left to `tar` alone if another one has it already: not if there is a link on the way, which `tar` does not
/// follow.
const PACK: &str = r#"unset TAR_OPTIONS
command -v tar >/dev/null || { echo "there is no tar" >&2; exit 127; }
root=$(pwd -P) || exit
for path do
  shift
  parent=$(cd "$(dirname "./$path")" 2>/dev/null && pwd -P) || continue
  case "$parent/" in "$root"/*) ;; *) continue ;; esac
  if [ -e "./$path" ] || [ -L "./$path" ]; then set -- "$@" "./$path"; fi
done
is_covered() {
  path=$1 parent=$(cd "$(dirname "$1")" && pwd -P)
  shift
  for other do
    case "$path" in "$other"/*) ;; *) continue ;; esac
    if [ -L "$other" ]; then continue; fi
    rest=$(dirname "$path")
    if [ "$parent" = "$(cd "$other" && pwd -P)${rest#"$other"}" ]; then return 0; fi
  done
  return 1
}
for path do
  shift
  if ! is_covered "$path" "$@"; then set -- "$@" "$path"; fi
done
if [ $# -gt 0 ]; then exec tar cf - "$@"; fi"#;

/// What the user wants to have from a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// As [`moatvm_policy::output_path`] returns them, each once.
    paths: Vec<String>,
    /// Where they go, instead of a directory in the state directory.
    dir: Option<PathBuf>,
    max_bytes: u64,
}

/// What has come back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unpacked {
    /// Where it is. `None` if there is nothing.
    pub dir: Option<PathBuf>,
    pub files: u64,
    pub bytes: u64,
    /// Of the paths that were asked for, those of which something has arrived, and the others.
    pub paths: Vec<String>,
    pub missing: Vec<String>,
    /// How many entries were left out, and the first of them in words for the user.
    pub left_out: u64,
    pub notes: Vec<String>,
    /// Why this may not be all, in words for the user.
    pub incomplete: Option<String>,
    /// Whether there are files that a browser would run scripts from.
    pub has_pages: bool,
}

/// An archive that has arrived, which nobody has looked at.
#[derive(Debug)]
pub(crate) struct Fetched {
    archive: PathBuf,
    incomplete: Option<String>,
}

impl Wanted {
    /// It fails if there are too many paths, or if nothing can go to `dir`.
    pub fn new(paths: Vec<String>, dir: Option<PathBuf>, max_bytes: Option<u64>) -> Result<Self> {
        let mut wanted = Self {
            paths: Vec::new(),
            dir,
            max_bytes: max_bytes.unwrap_or(MAX_BYTES),
        };
        for path in paths {
            if !wanted.paths.contains(&path) {
                wanted.paths.push(path);
            }
        }
        if wanted.paths.len() > MAX_OUTPUTS {
            return Err(Error::Invalid(format!(
                "a session brings back at most {MAX_OUTPUTS} paths"
            )));
        }
        // Better now than when the work is done.
        if let Some(dir) = &wanted.dir {
            drop(Target::at(dir)?);
        }
        Ok(wanted)
    }

    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    fn limits(&self) -> Limits {
        let times = u32::try_from(self.max_bytes.div_ceil(MAX_BYTES)).unwrap_or(u32::MAX);
        Limits {
            bytes: self.max_bytes.saturating_add(MAX_FILES * HEADERS),
            time: TIME.saturating_mul(times.clamp(1, 1000)),
        }
    }

    fn too_large(&self) -> Error {
        failed(format!(
            "there is more than {} or {MAX_FILES} files. --out-max allows more bytes",
            moatvm_policy::Size(self.max_bytes)
        ))
    }
}

fn failed(why: impl std::fmt::Display) -> Error {
    Error::Workspace(format!("bring files back from the VM: {why}"))
}

/// Whether `path` is `parent` or something in it.
fn is_below(path: &str, parent: &str) -> bool {
    path.strip_prefix(parent)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Has the guest pack what is wanted of the workspace `dir`, and writes that to the new file `archive` without a look at
/// it. If that fails, the file is gone: the agent's work may need the space.
pub(crate) fn fetch<D: Dial>(
    guest: &Guest<D>,
    agent: &Exec,
    dir: &str,
    wanted: &Wanted,
    archive: &Path,
) -> Result<Fetched> {
    let fetched = fetch_to(guest, agent, dir, wanted, archive);
    if fetched.is_err() {
        let _ = fs::remove_file(archive);
    }
    fetched
}

fn fetch_to<D: Dial>(guest: &Guest<D>, agent: &Exec, dir: &str, wanted: &Wanted, archive: &Path) -> Result<Fetched> {
    let mut words = ["sh", "-c", PACK, "moat"].map(str::to_owned).to_vec();
    words.extend(wanted.paths.iter().cloned());
    let exec = Exec {
        args: words,
        cwd: dir.to_owned(),
        tty: None,
        ..agent.clone()
    };
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(archive);
    let file = file.map_err(|e| Error::io(&archive.display().to_string(), e))?;
    let limits = wanted.limits();
    let (exit, said) = guest.run_into(&exec, file, limits).map_err(|e| match e {
        moatvm_proto::Error::LimitExceeded(_) => wanted.too_large(),
        e => failed(e),
    })?;
    let said = String::from_utf8_lossy(&said);
    let said: String = said.lines().next().unwrap_or_default().chars().take(MAX_NOTE).collect();
    let said = printable(&said);
    match exit.code {
        0 => Ok(None),
        127 => Err(failed(format!(
            "the image lacks a program that this needs (docs/output.md): {said}"
        ))),
        // It goes on after a file that it cannot read or that changes meanwhile.
        code => Ok(Some(format!("tar in the VM ended with exit code {code}: {said}"))),
    }
    .map(|incomplete| Fetched {
        archive: archive.to_owned(),
        incomplete,
    })
}

/// A directory that is being filled. It gets its name when it is complete, and is gone if that does not happen.
#[derive(Debug)]
pub(crate) struct Target {
    unfinished: PathBuf,
    dir: PathBuf,
    /// Held as long as somebody works on it, which can be longer than the session lives.
    _lock: File,
}

impl Target {
    /// For the end of the session `name`: where the user wants it, or else in the state directory. If that has become
    /// impossible meanwhile, it says so.
    pub fn for_end(state: &Path, name: &str, wanted: &Wanted) -> Result<(Self, Option<String>)> {
        let why = match wanted.dir.as_deref().map(Self::at) {
            Some(Ok(target)) => return Ok((target, None)),
            Some(Err(e)) => Some(e.to_string()),
            None => None,
        };
        let dirs = state::outputs(state)?;
        let target = Self::make(dirs.join(format!(".{name}")), dirs.join(name));
        Ok((target.map_err(|e| Error::io(&dirs.display().to_string(), e))?, why))
    }

    /// For what somebody takes from the session `name` while it runs. Each time that is another directory.
    pub fn for_now(state: &Path, name: &str, wanted: &Wanted) -> Result<Self> {
        if let Some(dir) = &wanted.dir {
            return Self::at(dir);
        }
        let dirs = state::outputs(state)?;
        // A session that starts now must not find the directory before it is locked.
        let _all = state::lock_all(state).map_err(|e| Error::io(&dirs.display().to_string(), e))?;
        for number in 2..MAX_NAMES {
            let name = format!("{name}-{number}");
            let (unfinished, dir) = (dirs.join(format!(".{name}")), dirs.join(name));
            if fs::symlink_metadata(&dir).is_ok() {
                continue;
            }
            match Self::make(unfinished, dir) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                target => return target.map_err(|e| Error::io(&dirs.display().to_string(), e)),
            }
        }
        Err(failed(format!(
            "there are too many results of session {name} in {}",
            dirs.display()
        )))
    }

    /// At a place of the user's, which has to be empty or not there.
    fn at(dir: &Path) -> Result<Self> {
        let shown = printable(&dir.to_string_lossy());
        let refused = |why: &str| Error::Invalid(format!("--out-dir {shown}: {why}"));
        let io = |e: io::Error| refused(&e.to_string());
        let dir = std::path::absolute(dir).map_err(io)?;
        let dir = match fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
                    return Err(refused("not a name for a directory"));
                };
                let parent = parent.canonicalize();
                parent
                    .map_err(|e| refused(&format!("the directory it is in: {e}")))?
                    .join(name)
            }
            Err(e) => return Err(io(e)),
            Ok(_) => {
                let dir = dir.canonicalize().map_err(io)?;
                if !dir.is_dir() || fs::read_dir(&dir).map_err(io)?.next().is_some() {
                    return Err(refused("it has to be an empty directory, or not exist yet"));
                }
                // Another directory will take its place.
                let device = |dir: &Path| fs::metadata(dir).map(|dir| dir.dev());
                let is_mounted = match dir.parent() {
                    Some(parent) => device(parent).map_err(io)? != device(&dir).map_err(io)?,
                    None => true,
                };
                if is_mounted || std::env::current_dir().is_ok_and(|current| current == dir) {
                    return Err(refused("take a new directory in it, because this one is in use"));
                }
                dir
            }
        };
        let parent = dir.parent().ok_or_else(|| refused("not a name for a directory"))?;
        let unfinished = parent.join(format!(
            ".moat-{}-{}",
            std::process::id(),
            state::random_name().map_err(io)?
        ));
        Self::make(unfinished, dir).map_err(io)
    }

    fn make(unfinished: PathBuf, dir: PathBuf) -> io::Result<Self> {
        DirBuilder::new().mode(0o700).create(&unfinished)?;
        let lock = File::open(&unfinished)?;
        // Nobody else has it. Where there are no locks, it is as if nobody worked on it.
        let _ = lock.try_lock();
        Ok(Self {
            unfinished,
            dir,
            _lock: lock,
        })
    }

    /// What has to go if the process ends before this is done.
    pub fn unfinished(&self) -> &Path {
        &self.unfinished
    }

    /// Fails if there is something in the place meanwhile.
    fn finish(self) -> Result<PathBuf> {
        fs::rename(&self.unfinished, &self.dir).map_err(|e| Error::io(&self.dir.display().to_string(), e))?;
        Ok(self.dir.clone())
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        if self.unfinished.exists() {
            workspace::remove(&self.unfinished);
        }
    }
}

/// Unpacks what [`fetch`] has brought. Either all of it is at the target then, apart from what is left out, or nothing.
pub(crate) fn unpack(fetched: &Fetched, wanted: &Wanted, target: Target) -> Result<Unpacked> {
    let file = File::open(&fetched.archive).map_err(|e| Error::io("read what the VM has sent", e))?;
    let mut unpacker = Unpacker {
        dir: target.unfinished(),
        wanted,
        arrived: vec![Arrived::default(); wanted.paths.len()],
        made: 0,
        files: HashSet::new(),
        dirs: HashSet::new(),
        last: None,
        result: Unpacked {
            incomplete: fetched.incomplete.clone(),
            ..Unpacked::default()
        },
    };
    unpacker.unpack(BufReader::new(file))?;
    let Unpacker {
        arrived, mut result, ..
    } = unpacker;
    for (path, arrived) in wanted.paths.iter().zip(arrived) {
        let list = if arrived.is_something() {
            &mut result.paths
        } else {
            &mut result.missing
        };
        list.push(path.clone());
    }
    if !result.paths.is_empty() {
        result.dir = Some(target.finish()?);
    }
    Ok(result)
}

struct Unpacker<'a> {
    dir: &'a Path,
    wanted: &'a Wanted,
    /// For each path that is wanted.
    arrived: Vec<Arrived>,
    /// How many files and directories there are.
    made: u64,
    /// The files that were unpacked, which a hard link can lead to, and the directories.
    files: HashSet<String>,
    dirs: HashSet<String>,
    /// What was left out last.
    last: Option<String>,
    result: Unpacked,
}

/// What there is of a path that is wanted.
#[derive(Clone, Copy, Default)]
struct Arrived {
    file: bool,
    directory: bool,
    left_out: bool,
}

impl Arrived {
    /// An empty directory is what the program has made. One from which everything was left out is not.
    fn is_something(self) -> bool {
        self.file || self.directory && !self.left_out
    }
}

/// Why an entry is not unpacked.
enum Stop {
    /// Only this one, for the reason, with the part of the path that the user gets to see.
    Skip(String, &'static str),
    /// All of it.
    Fail(Error),
}

impl From<Error> for Stop {
    fn from(e: Error) -> Self {
        Self::Fail(e)
    }
}

impl Unpacker<'_> {
    fn unpack(&mut self, input: impl Read) -> Result<()> {
        let broken = |e| failed(format!("what the VM has sent is broken: {e}"));
        let mut archive = Archive::new(input);
        while let Some(entry) = archive.next_entry().map_err(broken)? {
            match self.entry(&entry, &mut archive) {
                Ok(()) => {}
                Err(Stop::Skip(path, why)) => self.leave_out(path, why),
                Err(Stop::Fail(e)) => return Err(e),
            }
        }
        Ok(())
    }

    fn leave_out(&mut self, path: String, why: &str) {
        self.note_arrival(path.trim_start_matches("./"), |arrived| arrived.left_out = true);
        // Such as everything in one `.git`.
        if self.last.as_ref() == Some(&path) {
            return;
        }
        self.result.left_out += 1;
        if self.result.notes.len() < MAX_NOTES {
            let shown: String = printable(&path).chars().take(MAX_NOTE).collect();
            self.result.notes.push(format!("{shown}: {why}"));
        }
        self.last = Some(path);
    }

    fn entry(&mut self, entry: &Entry, archive: &mut Archive<impl Read>) -> std::result::Result<(), Stop> {
        let path = path_of(&entry.path)?;
        let skip = |why| Err(Stop::Skip(path.clone(), why));
        if !self.wanted.paths.iter().any(|wanted| is_below(&path, wanted)) {
            return skip("nobody has asked for it");
        }
        match entry.kind {
            EntryType::Directory => {
                check_names(&path, false)?;
                self.make_dirs(&path)?;
            }
            EntryType::Regular | EntryType::Continuous => {
                let mut file = self.make_file(&path, entry.size)?;
                archive
                    .copy_content(&mut file)
                    .map_err(|e| failed(format!("{}: {e}", printable(&path))))?;
            }
            EntryType::Link => {
                let target = path_of(entry.link.as_deref().unwrap_or_default());
                let Some(target) = target.ok().filter(|target| self.files.contains(target)) else {
                    return skip("a hard link to something that is not there");
                };
                let io = |e| Stop::Fail(Error::io("copy a file", e));
                // We have made it, so it is an ordinary file.
                let mut from = File::open(self.dir.join(target)).map_err(io)?;
                let size = from.metadata().map_err(io)?.len();
                let mut file = self.make_file(&path, size)?;
                io::copy(&mut from, &mut file).map_err(io)?;
            }
            EntryType::Symlink => return skip("a symbolic link"),
            _ => return skip("not an ordinary file"),
        }
        let is_directory = entry.kind == EntryType::Directory;
        self.note_arrival(&path, |arrived| {
            arrived.directory |= is_directory;
            arrived.file |= !is_directory;
        });
        Ok(())
    }

    fn note_arrival(&mut self, path: &str, note: impl Fn(&mut Arrived)) {
        for (arrived, wanted) in self.arrived.iter_mut().zip(&self.wanted.paths) {
            if is_below(path, wanted) {
                note(arrived);
            }
        }
    }

    /// Makes an empty file that will have `size` bytes.
    fn make_file(&mut self, path: &str, size: u64) -> std::result::Result<File, Stop> {
        check_names(path, true)?;
        if let Some((parent, _)) = path.rsplit_once('/') {
            self.make_dirs(parent)?;
        }
        let bytes = self.result.bytes.checked_add(size);
        let bytes = bytes.filter(|&bytes| bytes <= self.wanted.max_bytes);
        let bytes = bytes.ok_or_else(|| self.wanted.too_large())?;
        self.count()?;
        // Never executable, and nobody else's.
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.dir.join(path))
            .map_err(|e| self.not_made(path, e))?;
        self.result.bytes = bytes;
        self.result.files += 1;
        self.result.has_pages |= is_page(path);
        self.files.insert(path.to_owned());
        Ok(file)
    }

    fn make_dirs(&mut self, path: &str) -> std::result::Result<(), Stop> {
        if self.dirs.contains(path) {
            return Ok(());
        }
        let ends = path.match_indices('/').map(|(at, _)| at).chain([path.len()]);
        for part in ends.map(|end| &path[..end]) {
            if self.dirs.contains(part) {
                continue;
            }
            let dir = self.dir.join(part);
            match DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => self.count()?,
                // It can have the same name in other letters. There are no links here.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => {}
                Err(e) => return Err(self.not_made(part, e)),
            }
            self.dirs.insert(part.to_owned());
        }
        Ok(())
    }

    fn count(&mut self) -> Result<()> {
        self.made += 1;
        if self.made > MAX_FILES {
            return Err(self.wanted.too_large());
        }
        Ok(())
    }

    /// Whether it is the name, or something that the next file would fail for as well.
    fn not_made(&self, path: &str, e: io::Error) -> Stop {
        use io::ErrorKind::{AlreadyExists, InvalidFilename, InvalidInput, NotADirectory};
        match e.kind() {
            AlreadyExists | NotADirectory => Stop::Skip(path.to_owned(), "there is something with this name already"),
            InvalidFilename | InvalidInput => Stop::Skip(path.to_owned(), "this system does not take the name"),
            _ if e.raw_os_error() == Some(Errno::ILSEQ.raw_os_error()) => {
                Stop::Skip(path.to_owned(), "this system does not take the name")
            }
            _ => Stop::Fail(Error::io(&format!("write {}", printable(path)), e)),
        }
    }
}

/// The path of an entry in its shortest form.
fn path_of(bytes: &[u8]) -> std::result::Result<String, Stop> {
    let skip = |why| Stop::Skip(String::from_utf8_lossy(bytes).chars().take(MAX_PATH).collect(), why);
    let path = std::str::from_utf8(bytes).map_err(|_| skip("the name is not UTF-8"))?;
    if path.starts_with('/') {
        return Err(skip("not in the workspace"));
    }
    let parts: Vec<_> = path.split('/').filter(|part| !matches!(*part, "" | ".")).collect();
    if parts.is_empty() || parts.contains(&"..") {
        return Err(skip("not in the workspace"));
    }
    let path = parts.join("/");
    if path.len() > MAX_PATH {
        return Err(skip("the path is too long"));
    }
    if path.contains(commands_terminal) {
        return Err(skip("the name has control characters"));
    }
    Ok(path)
}

/// Refuses names with which a program would find a repository here, and with it commands to run. `docs/output.md` says
/// why a file `HEAD` is one of them.
fn check_names(path: &str, is_file: bool) -> std::result::Result<(), Stop> {
    let mut end = 0;
    for name in path.split('/') {
        end += name.len();
        if is_repository(name) {
            return Err(Stop::Skip(path[..end].to_owned(), "it would be a repository"));
        }
        end += 1;
    }
    let name = path.rsplit('/').next().unwrap_or_default();
    if is_file && plain(name) == "head" {
        return Err(Stop::Skip(
            path.to_owned(),
            "with a file of this name, Git could take the directory for a repository",
        ));
    }
    Ok(())
}

fn is_repository(name: &str) -> bool {
    let name = plain(name);
    // The short names of Windows.
    matches!(name.as_str(), ".git" | ".hg" | ".jj")
        || name
            .strip_prefix("git~")
            .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// The name as the file systems see it that see the least: without case, without characters that HFS+ ignores, and for
/// Windows without dots and spaces at the end and what is behind a colon.
fn plain(name: &str) -> String {
    let is_ignored = |c: char| matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{ad}');
    let name: String = name.chars().filter(|&c| !is_ignored(c)).collect();
    let name = name.split(':').next().unwrap_or_default();
    name.trim_end_matches(['.', ' ']).to_lowercase()
}

/// Whether a browser runs scripts in a file with this name.
fn is_page(path: &str) -> bool {
    let extension = path.rsplit('/').next().and_then(|name| name.rsplit_once('.'));
    let extension = extension.map(|(_, extension)| extension.to_ascii_lowercase());
    extension.is_some_and(|extension| {
        matches!(
            extension.as_str(),
            "html" | "htm" | "xhtml" | "xht" | "shtml" | "mhtml" | "svg" | "svgz" | "xml"
        )
    })
}

#[cfg(test)]
#[path = "output/tests.rs"]
mod tests;
