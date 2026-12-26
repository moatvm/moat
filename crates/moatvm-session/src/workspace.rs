//! The workspace: a clone of the user's repository goes into the VM, and the agent's commits come back as a branch.
//!
//! What comes back was written by an attacker. It arrives as a Git bundle, is unpacked in a repository of its own that
//! has no hooks and no configuration from anywhere, and only commits that pass Git's checks move on into the user's
//! repository. Nothing is ever checked out on the host. See `docs/run.md`.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use moatvm_proto::host::{Dial, Guest, Limits};
use moatvm_proto::{Exec, printable};
use rustix::fs::OFlags;

use crate::user::{self, User};
use crate::{Error, Result};

/// Where the workspace is in the VM.
pub const GUEST_DIR: &str = "/work";
/// Where the bundles are on their way. It belongs to the agent's user.
const GUEST_TRANSFER: &str = "/run/moat";

/// The largest result that is taken over.
const MAX_RESULT: u64 = 1 << 30;
/// How long each step with a whole repository may take: packing, copying, checking.
const LONG: Duration = Duration::from_secs(600);
/// How long Git may take for a question.
const SHORT: Duration = Duration::from_secs(30);
/// The largest policy file.
const MAX_POLICY: u64 = 1 << 20;
/// Address space in KiB of a Git process that reads what the guest wrote. A pack of a few kilobytes can describe an
/// object of many gigabytes.
const MEMORY_KIB: &str = "4194304";

/// Exit code of [`COLLECT`] if there is nothing new.
const NOTHING_NEW: u8 = 3;

/// Makes the workspace directory, as root in the guest. Arguments: directory, user.
const MAKE_DIR: &str = r#"mkdir -p "$1" && chown "${2:-0}" "$1""#;

/// Unpacks the workspace, as the agent's user. Arguments: bundle, branch, object format, user name, email.
const UNPACK: &str = r#"set -eu
git init -q -b "$2" --object-format="$3" .
if [ -n "$4" ]; then git config user.name "$4"; fi
if [ -n "$5" ]; then git config user.email "$5"; fi
git fetch -q "$1" HEAD
git reset -q --hard FETCH_HEAD
rm -f "$1"
"#;

/// Ends what the agent left running, so that nothing changes the files any more. As root: a user with too many processes
/// could not even start this. `kill -1` leaves out the shell itself, and the kernel leaves out PID 1.
const STOP: &str = "kill -KILL -1 2>/dev/null || true";

/// Packs what is new, as the agent's user. Arguments: bundle, base commit. What the agent did not commit becomes a last
/// commit: the VM is about to go away. The assignments are there because a command that fails inside a test counts as no
/// output, and that would mean that there is no work.
const COLLECT: &str = r#"set -eu
export GIT_AUTHOR_NAME="${GIT_AUTHOR_NAME:-$(git config user.name || echo moat)}"
export GIT_AUTHOR_EMAIL="${GIT_AUTHOR_EMAIL:-$(git config user.email || echo moat@localhost)}"
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
rm -f "$(git rev-parse --git-dir)/index.lock"
changes=$(git status --porcelain)
if [ -n "$changes" ]; then
  git add -A --ignore-errors || true
  git diff --cached --quiet ||
    git -c core.hooksPath=/dev/null -c commit.gpgSign=false commit -q --no-verify \
      -m "Uncommitted changes at the end of the Moat session"
fi
new=$(git rev-list -n 1 HEAD "^$2")
if [ -z "$new" ]; then exit 3; fi
rm -f "$1"
git bundle create -q "$1" HEAD "^$2"
"#;

/// The repository the session works on.
#[derive(Clone, Debug)]
pub struct Repository {
    root: PathBuf,
    user: User,
    /// The commit the agent starts from.
    base: String,
    object_format: String,
    author: (String, String),
    /// [`GUEST_DIR`] and [`GUEST_TRANSFER`], except in tests, where the guest is this machine.
    guest_dir: String,
    guest_transfer: String,
    /// Whether there are changes that are not committed. They stay out of the VM.
    pub dirty: bool,
}

/// What a session has brought.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    pub branch: String,
    pub commit: String,
    /// How many commits the branch has that the base does not.
    pub commits: u64,
}

impl Repository {
    /// The repository that `dir` is in, as it is now.
    pub fn open(dir: &Path, user: User) -> Result<Self> {
        let mut repository = Self {
            root: dir.to_owned(),
            user,
            base: String::new(),
            object_format: String::new(),
            author: Default::default(),
            guest_dir: GUEST_DIR.to_owned(),
            guest_transfer: GUEST_TRANSFER.to_owned(),
            dirty: false,
        };
        let invalid = |what: &str, why: String| Error::Workspace(format!("{what}: {why}"));
        let root = repository
            .ask(&["rev-parse", "--show-toplevel"])
            .map_err(|e| invalid("Moat works on a Git repository with files", e))?;
        repository.root = PathBuf::from(root);
        repository.base = repository.head()?;
        if repository.ask(&["rev-parse", "--is-shallow-repository"]).as_deref() != Ok("false") {
            return Err(Error::Workspace(
                "this is a shallow clone, which cannot be passed on: run git fetch --unshallow".to_owned(),
            ));
        }
        repository.object_format = repository
            .ask(&["rev-parse", "--show-object-format"])
            .map_err(|e| invalid("git rev-parse", e))?;
        let config = |name| repository.ask(&["config", "--get", name]).unwrap_or_default();
        let author = (config("user.name"), config("user.email"));
        repository.author = author;
        repository.dirty = repository
            .ask(&["--no-optional-locks", "status", "--porcelain"])
            .is_ok_and(|changes| !changes.is_empty());
        Ok(repository)
    }

    /// The commit the agent starts from.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Whose repository it is, or who called `sudo`.
    pub fn user(&self) -> &User {
        &self.user
    }

    /// The text of `moat.toml` in the user's checkout, if there is one. It is read before the VM starts and never from
    /// the VM.
    pub fn policy_file(&self) -> Result<Option<String>> {
        let path = self.root.join("moat.toml");
        let failed = |e| Error::io(&path.display().to_string(), e);
        // The file came with the repository, and we are root: a link could make us quote some other file in an error.
        let flags = (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed();
        let file = match File::options().read(true).custom_flags(flags).open(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other.map_err(failed)?,
        };
        let metadata = file.metadata().map_err(failed)?;
        if !metadata.is_file() || metadata.len() > MAX_POLICY {
            return Err(Error::Workspace(format!(
                "{} is not a regular file of at most 1 MiB",
                path.display()
            )));
        }
        let mut text = String::new();
        file.take(MAX_POLICY).read_to_string(&mut text).map_err(failed)?;
        Ok(Some(text))
    }

    fn head(&self) -> Result<String> {
        self.ask(&["rev-parse", "--verify", "HEAD^{commit}"]).map_err(|_| {
            Error::Workspace("the repository has no commit yet that the agent could start from".to_owned())
        })
    }

    fn git(&self, dir: &Path) -> Command {
        let mut command = self.user.command("git");
        command.arg("-C").arg(dir);
        command
    }

    fn ask(&self, args: &[&str]) -> std::result::Result<String, String> {
        user::output(self.git(&self.root).args(args), SHORT).map(|text| text.trim_end_matches('\n').to_owned())
    }

    /// Puts a clone of the repository into the guest, on the new branch `branch`: everything `HEAD` can reach, and
    /// nothing else. [`make_dir`] comes before. Other branches, the stash, the configuration and files that are not committed stay here.
    pub fn send<D: Dial>(&self, guest: &Guest<D>, agent: &Exec, branch: &str) -> Result<()> {
        let failed = |e: String| Error::Workspace(format!("copy the repository into the VM: {e}"));
        let inbox = format!("{}/workspace.bundle", self.guest_transfer);
        let mut child = self
            .git(&self.root)
            .args(["bundle", "create", "-q", "-", "HEAD"])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| Error::io("run git", e))?;
        let bundle = child.stdout.take().ok_or_else(|| failed("no output".to_owned()))?;
        let sent = guest.put_file(&inbox, 0o600, &agent.user, bundle, LONG);
        // The pipe is closed now, so git ends in any case.
        let status = child.wait().map_err(|e| Error::io("run git", e))?;
        sent.map_err(|e| failed(e.to_string()))?;
        if !status.success() {
            return Err(failed(format!("git bundle: {status}")));
        }
        if self.head()? != self.base {
            return Err(failed("HEAD has changed meanwhile, please start again".to_owned()));
        }
        let (name, email) = &self.author;
        let args = [&inbox, branch, &self.object_format, name, email];
        run(guest, agent, &self.guest_dir, UNPACK, &args).map_err(failed)?;
        Ok(())
    }

    /// Fetches what is new in the guest into `to`, a bundle. Returns whether there is anything.
    pub fn collect<D: Dial>(&self, guest: &Guest<D>, agent: &Exec, to: &mut File) -> Result<bool> {
        let failed = |e: String| Error::Workspace(format!("fetch the result from the VM: {e}"));
        let outbox = format!("{}/result.bundle", self.guest_transfer);
        if !run(guest, agent, &self.guest_dir, COLLECT, &[&outbox, &self.base]).map_err(failed)? {
            return Ok(false);
        }
        let limits = Limits {
            bytes: MAX_RESULT,
            time: LONG,
        };
        guest.get_file(&outbox, to, limits).map_err(|e| failed(e.to_string()))?;
        Ok(true)
    }

    /// Takes the commits in `bundle` over as the branch `branch`. `dir` is an empty directory of the user's. Returns
    /// `None` if they are all in the base already.
    pub fn import(&self, bundle: &Path, dir: &Path, branch: &str) -> Result<Option<Imported>> {
        let failed = |e: String| Error::Workspace(format!("take over the result: {e}"));
        let quarantine = dir.join("quarantine");
        // It borrows the objects of the user's repository and has none of its configuration.
        let mut clone = self.user.command("git");
        clone
            .args(["-c", "protocol.file.allow=always", "clone", "-q", "--bare", "--shared"])
            .args(["--template=", "--"])
            .args([&self.root, &quarantine]);
        user::output(&mut clone, LONG).map_err(failed)?;

        let checked = |dir: &Path, args: &[&str]| {
            let mut command = self.user.command("sh");
            command
                .args(["-c", r#"ulimit -v "$1" 2>/dev/null; shift; exec git "$@""#, "moat-git"])
                .args([MEMORY_KIB, "-C"])
                .arg(dir);
            for setting in SAFE {
                command.args(["-c", setting]);
            }
            user::output(command.args(args), LONG).map_err(failed)
        };
        let path = bundle
            .to_str()
            .ok_or_else(|| failed("a path is not UTF-8".to_owned()))?;
        let heads = checked(&quarantine, &["bundle", "unbundle", path])?;
        let commit = heads
            .lines()
            .find_map(|line| line.strip_suffix(" HEAD"))
            .filter(|id| matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| failed("the bundle has no HEAD".to_owned()))?;
        if checked(&quarantine, &["cat-file", "-t", commit])?.trim_end() != "commit" {
            return Err(failed("HEAD is not a commit".to_owned()));
        }
        let new = |dir: &Path| {
            let range = format!("^{}", self.base);
            let count = checked(dir, &["rev-list", "--count", commit, &range])?;
            count.trim_end().parse::<u64>().map_err(|e| failed(e.to_string()))
        };
        if new(&quarantine)? == 0 {
            return Ok(None);
        }

        const RESULT: &str = "refs/moat/result";
        checked(&quarantine, &["update-ref", RESULT, commit])?;
        let from = quarantine
            .to_str()
            .ok_or_else(|| failed("a path is not UTF-8".to_owned()))?;
        // A fetch checks every object it takes over, and that none is missing.
        #[rustfmt::skip]
        checked(&self.root, &[
            "fetch", "-q", "--no-tags", "--no-prune", "--no-write-fetch-head", "--no-recurse-submodules",
            "--no-auto-maintenance", from, &format!("{RESULT}:refs/heads/{branch}"),
        ])?;
        Ok(Some(Imported {
            branch: branch.to_owned(),
            commit: commit.to_owned(),
            commits: new(&self.root)?,
        }))
    }
}

/// Settings for Git when it reads what the guest wrote: check objects, run nothing, and do not take all of the memory.
const SAFE: [&str; 11] = [
    "fetch.fsckObjects=true",
    "transfer.fsckObjects=true",
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "protocol.file.allow=always",
    "gc.auto=0",
    "maintenance.auto=false",
    "core.bigFileThreshold=32m",
    "core.packedGitWindowSize=32m",
    "core.packedGitLimit=512m",
    "pack.threads=2",
];

/// Runs a shell script in the guest, with the user and the environment of `like`. `Ok(false)`: it has nothing new.
fn run<D: Dial>(
    guest: &Guest<D>,
    like: &Exec,
    cwd: &str,
    script: &str,
    args: &[&str],
) -> std::result::Result<bool, String> {
    let mut words = vec!["sh", "-c", script, "moat"];
    words.extend(args);
    let exec = Exec {
        args: words.into_iter().map(str::to_owned).collect(),
        cwd: cwd.to_owned(),
        tty: None,
        ..like.clone()
    };
    let limits = Limits {
        bytes: 64 << 10,
        time: LONG,
    };
    let done = guest.run(&exec, limits).map_err(|e| e.to_string())?;
    match done.exit.code {
        0 => Ok(true),
        NOTHING_NEW => Ok(false),
        code => {
            let said = String::from_utf8_lossy(&done.stderr);
            Err(format!("exit code {code} in the guest: {}", printable(said.trim())))
        }
    }
}

/// Makes the directory for the workspace, for the user of `agent`.
pub(crate) fn make_dir<D: Dial>(guest: &Guest<D>, agent: &Exec) -> Result<()> {
    prepare(guest, &Exec::default(), MAKE_DIR, &[GUEST_DIR, &agent.user])
}

/// Kills everything in the guest but `moat-init`.
pub(crate) fn stop<D: Dial>(guest: &Guest<D>) -> Result<()> {
    prepare(guest, &Exec::default(), STOP, &[])
}

/// Runs a shell script in the guest that prepares something for the agent.
pub(crate) fn prepare<D: Dial>(guest: &Guest<D>, agent: &Exec, script: &str, args: &[&str]) -> Result<()> {
    run(guest, agent, "/", script, args)
        .map(drop)
        .map_err(|e| Error::Guest(format!("prepare the guest: {e}")))
}

/// Removes a directory with everything in it, if it is there.
pub(crate) fn remove(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
}

#[cfg(all(test, target_os = "linux"))]
#[path = "workspace_tests.rs"]
pub(crate) mod tests;
