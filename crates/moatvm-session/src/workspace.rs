//! The workspace: a clone of the user's repository goes into the VM, and the agent's commits come back as a branch.
//!
//! What comes back was written by an attacker. It arrives as a Git bundle, is unpacked in a repository of its own that
//! has no hooks and no configuration from anywhere, and only commits that pass Git's checks move on into the user's
//! repository. Nothing is ever checked out on the host. See `docs/run.md`.

pub mod agreed;

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use moatvm_policy::{Rule, with_rule};
use moatvm_proto::host::{Dial, Guest, Limits};
use moatvm_proto::{Exec, printable};
use rustix::fs::OFlags;

use crate::attach::wire::Info;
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
/// The largest policy file. With escapes it still has to fit into a frame, together with the arguments.
const MAX_POLICY: u64 = 256 << 10;
/// Address space in KiB of a Git process that reads what the guest wrote. A pack of a few kilobytes can describe an
/// object of many gigabytes.
const MEMORY_KIB: u64 = 4 << 20;

/// How long the guest may take to kill its processes. A guest that is out of memory needs some seconds.
const STOP_TIME: Duration = Duration::from_secs(60);
/// How much of what a script in the guest prints is accepted.
const MAX_SAID: u64 = 1 << 20;
/// How many of the things that stayed behind are named, and how long each may be.
const MAX_NOTES: usize = 20;
const MAX_NOTE: usize = 300;

/// Exit code of [`COLLECT`] if there is nothing new.
const NOTHING_NEW: u8 = 3;

/// Makes the workspace directory, as root in the guest. Arguments: directory, user. The reserve is space that the agent
/// cannot use up, because packing its work needs some.
const MAKE_DIR: &str =
    r#"mkdir -p "$1" && chown "${2:-0}" "$1" && { fallocate -l 256M /.moat-reserve 2>/dev/null || true; }"#;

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
/// could not even start this. `kill -1` leaves out the shell itself, and the kernel leaves out PID 1. Then it frees the
/// space from [`MAKE_DIR`].
const STOP: &str = "kill -KILL -1 2>/dev/null; rm -f /.moat-reserve";

/// Packs what is new. What it prints is for [`note`].
const COLLECT: &str = include_str!("workspace/collect.sh");

/// Packs what is new so far, while the agent goes on, and changes nothing in its workspace. Arguments: bundle, base
/// commit, the most bytes the bundle may have. What it prints is for [`note`].
const COLLECT_SO_FAR: &str = r#"set -eu
find "$(dirname "$1")" -maxdepth 1 -name 'so-far-*' -mmin +30 -exec rm -rf {} + || :
if [ -n "$(git --no-optional-locks status --porcelain | head -n 1)" ]; then echo "pending yes"; fi
new=$(git rev-list -n 1 HEAD "^$2")
if [ -z "$new" ]; then exit 3; fi
git bundle create -q "$1" HEAD "^$2"
if [ "$(wc -c <"$1")" -gt "$3" ]; then
  rm -f "$1"
  echo "the result is larger than $3 bytes" >&2
  exit 1
fi
"#;

/// How many names a branch can get when those before are taken.
const MAX_NAMES: u32 = 100;

/// The repository the session works on.
#[derive(Clone, Debug)]
pub struct Repository {
    root: PathBuf,
    user: User,
    /// The commit the agent starts from.
    base: String,
    /// Whether the user has named it. Otherwise it is `HEAD`.
    is_named: bool,
    object_format: String,
    author: (String, String),
    /// [`GUEST_DIR`] and [`GUEST_TRANSFER`], except in tests, where the guest is this machine.
    guest_dir: String,
    guest_transfer: String,
    /// [`MAX_RESULT`], except in tests.
    max_result: u64,
    /// Whether there are changes that are not committed. They stay out of the VM.
    pub dirty: bool,
}

/// What [`Repository::collect`] has fetched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    /// Whether there is anything new.
    pub any: bool,
    /// What of the agent's work is not in it, in words for the user.
    pub left_behind: Vec<String>,
}

/// What a session has brought.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    /// The commit that the work started from.
    pub base: String,
    /// Another one than was asked for if that could not take the commits without losing some.
    pub branch: String,
    /// Whether the branch was already like this.
    pub unchanged: bool,
    pub commit: String,
    /// How many commits the branch has that the base does not.
    pub commits: u64,
}

impl Repository {
    /// The repository that `dir` is in, as it is now.
    pub fn open(dir: &Path, user: User) -> Result<Self> {
        Self::open_at(dir, user, None)
    }

    /// The same for an agent that starts from the commit `rev`, however that is named.
    pub fn open_at(dir: &Path, user: User, rev: Option<&str>) -> Result<Self> {
        let mut repository = Self {
            root: dir.to_owned(),
            user,
            base: String::new(),
            is_named: rev.is_some(),
            object_format: String::new(),
            author: Default::default(),
            guest_dir: GUEST_DIR.to_owned(),
            guest_transfer: GUEST_TRANSFER.to_owned(),
            max_result: MAX_RESULT,
            dirty: false,
        };
        let invalid = |what: &str, why: String| Error::Workspace(format!("{what}: {why}"));
        let root = repository
            .ask(&["rev-parse", "--show-toplevel"])
            .map_err(|e| invalid("Moat works on a Git repository with files", e))?;
        repository.root = PathBuf::from(root);
        // Git finds a repository also in a directory that only looks like the inside of one, and that can be part of
        // what somebody has cloned, with settings that run a program. `git` below forbids that, but Git before 2.38 does
        // not know the setting. What Git calls `.git` is never part of a repository, and wins at the top of one.
        if repository.root.join(".git").symlink_metadata().is_err() {
            return Err(Error::Workspace(format!(
                "{} has no .git, so its settings can come from somebody else: start Moat in an ordinary checkout",
                repository.root.display()
            )));
        }
        repository.base = match rev {
            Some(rev) => repository.commit(rev)?,
            None => repository.head()?,
        };
        if repository.ask(&["rev-parse", "--is-shallow-repository"]).as_deref() != Ok("false") {
            return Err(Error::Workspace(
                "this is a shallow clone, which cannot be passed on: run git fetch --unshallow".to_owned(),
            ));
        }
        // Git cannot have a branch `moat/<session>` beside it, and would say so only when the work is done.
        if repository.ask(&["show-ref", "--verify", "refs/heads/moat"]).is_ok() {
            return Err(Error::Workspace(
                "there is a branch called moat, so there can be no branch moat/<session> for the result: rename it \
                 with git branch -m moat <other name>"
                    .to_owned(),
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

    /// The repository of a session that runs in another process.
    pub(crate) fn of(session: &Info, user: User) -> Self {
        Self {
            root: session.repository.clone(),
            user,
            base: session.base.clone(),
            is_named: false,
            object_format: session.object_format.clone(),
            author: Default::default(),
            guest_dir: GUEST_DIR.to_owned(),
            guest_transfer: GUEST_TRANSFER.to_owned(),
            max_result: MAX_RESULT,
            dirty: false,
        }
    }

    /// The commit the agent starts from.
    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn object_format(&self) -> &str {
        &self.object_format
    }

    /// The directory of Git that all worktrees of the repository share.
    pub(crate) fn common_dir(&self) -> Result<PathBuf> {
        let dir = self
            .ask(&["rev-parse", "--git-common-dir"])
            .map_err(|e| Error::Workspace(format!("find the repository: {e}")))?;
        // It can be relative to the root.
        let dir = self.root.join(dir);
        dir.canonicalize().map_err(|e| Error::io(&dir.display().to_string(), e))
    }

    /// Whose repository it is, or who called `sudo`.
    pub fn user(&self) -> &User {
        &self.user
    }

    /// The text of `moat.toml` in the user's checkout, if there is one. It is read before the VM starts and never from
    /// the VM.
    pub fn policy_file(&self) -> Result<Option<String>> {
        read_policy(&self.root)
    }

    /// Whether the guest can run the file `path` of the commit the agent starts from.
    pub(crate) fn check_script(&self, path: &str) -> Result<()> {
        let failed = |why: &str| Err(Error::Workspace(format!("the setup script {} {why}", printable(path))));
        // With a dot in front it cannot be an option.
        let relative = format!("./{path}");
        let args = ["--literal-pathspecs", "ls-tree", "-z", &self.base, &relative];
        let entry = self
            .ask(&args)
            .map_err(|e| Error::Workspace(format!("look for the setup script: {e}")))?;
        match entry.split(' ').next().unwrap_or_default() {
            "100755" => Ok(()),
            "" => failed("is not in the last commit, from which the agent starts: commit it"),
            "100644" => failed("is not executable: git add --chmod=+x, and commit that"),
            _ => failed("is not an ordinary file"),
        }
    }

    fn head(&self) -> Result<String> {
        self.ask(&["rev-parse", "--verify", "HEAD^{commit}"]).map_err(|_| {
            Error::Workspace("the repository has no commit yet that the agent could start from".to_owned())
        })
    }

    /// The commit that `rev` names now.
    fn commit(&self, rev: &str) -> Result<String> {
        // It could be an option.
        let is_name = !rev.is_empty() && !rev.starts_with('-') && !rev.contains(char::is_control);
        let commit = is_name.then(|| self.ask(&["rev-parse", "--verify", "-q", &format!("{rev}^{{commit}}")]));
        commit
            .and_then(std::result::Result::ok)
            .ok_or_else(|| Error::Workspace(format!("--rev {}: there is no such commit here", printable(rev))))
    }

    fn git(&self, dir: &Path) -> Command {
        let mut command = self.user.command("git");
        command.args(["-c", NO_EMBEDDED]).arg("-C").arg(dir);
        command
    }

    fn ask(&self, args: &[&str]) -> std::result::Result<String, String> {
        user::output(self.git(&self.root).args(args), SHORT).map(|text| text.trim_end_matches('\n').to_owned())
    }

    /// Whether there is a branch already that a session with this name would take for its own, whatever the user calls
    /// it. An older session can have left it, and [`import`](Self::import) could move it.
    pub(crate) fn has_result_of(&self, session: &str) -> Result<bool> {
        let moat = "refs/heads/moat";
        let there = self.ask(&[
            "for-each-ref",
            "--count=1",
            "--format=%(refname)",
            &format!("{moat}/{session}"),
            &format!("{moat}/{session}-*"),
            &format!("{moat}/*-{session}"),
            &format!("{moat}/*-{session}-*"),
        ]);
        there
            .map(|there| !there.is_empty())
            .map_err(|e| Error::Workspace(format!("look for branches of older sessions: {e}")))
    }

    /// Puts a clone of the repository into the guest, on the new branch `branch`: everything the base can reach, and
    /// nothing else. `make_dir` comes before. Other branches, the stash, the configuration and files that are not
    /// committed stay here.
    pub fn send<D: Dial>(&self, guest: &Guest<D>, agent: &Exec, branch: &str) -> Result<()> {
        let failed = |e: String| Error::Workspace(format!("copy the repository into the VM: {e}"));
        let inbox = format!("{}/workspace.bundle", self.guest_transfer);
        // `git bundle` packs only what has a name, and the user's repository shall get no new one. So this writes the
        // few lines in front of the pack. It is the repository itself that packs: a partial clone fetches what it lacks.
        let mut git = self.git(&self.root);
        if self.is_named {
            git.args([
                "pack-objects",
                "-q",
                "--revs",
                "--stdout",
                "--thin",
                "--delta-base-offset",
            ])
            .stdin(Stdio::piped());
        } else {
            git.args(["bundle", "create", "-q", "-", "HEAD"]);
        }
        let mut child = git
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| Error::io("run git", e))?;
        let head = match child.stdin.take() {
            None => String::new(),
            Some(mut stdin) => {
                // If it has ended already, its status says so.
                let _ = writeln!(stdin, "{}", self.base);
                match self.object_format.as_str() {
                    "sha1" => format!("# v2 git bundle\n{} HEAD\n\n", self.base),
                    format => format!("# v3 git bundle\n@object-format={format}\n{} HEAD\n\n", self.base),
                }
            }
        };
        let pack = child.stdout.take().ok_or_else(|| failed("no output".to_owned()))?;
        let sent = guest.put_file(&inbox, 0o600, &agent.user, head.as_bytes().chain(pack), LONG);
        // The pipe is closed now, so git ends in any case.
        let status = child.wait().map_err(|e| Error::io("run git", e))?;
        sent.map_err(|e| failed(e.to_string()))?;
        if !status.success() {
            return Err(failed(format!("git could not pack it: {status}")));
        }
        if !self.is_named && self.head()? != self.base {
            return Err(failed("HEAD has changed meanwhile, please start again".to_owned()));
        }
        let (name, email) = &self.author;
        let args = [&inbox, branch, &self.object_format, name, email];
        run(guest, agent, &self.guest_dir, UNPACK, &args, LONG).map_err(failed)?;
        Ok(())
    }

    /// Fetches what is new in the guest into `to`, a bundle. The agent has ended. What it has not committed at or below
    /// `outputs` is not part of it.
    pub fn collect<D: Dial>(
        &self,
        guest: &Guest<D>,
        agent: &Exec,
        outputs: &[String],
        to: &mut File,
    ) -> Result<Collected> {
        self.collect_with(COLLECT, "result", outputs, guest, agent, to)
    }

    /// Fetches the new commits in the guest into `to`, a bundle, while the agent goes on.
    pub(crate) fn collect_so_far<D: Dial>(&self, guest: &Guest<D>, agent: &Exec, to: &mut File) -> Result<Collected> {
        let collected = self.collect_with(COLLECT_SO_FAR, &so_far(), &[], guest, agent, to);
        // It is only in the way, and the space is the agent's.
        let _ = run(guest, agent, "/", r#"rm -f "$1""#, &[&self.so_far_bundle()], SHORT);
        collected
    }

    /// Removes what [`Repository::collect_so_far`] is writing in the guest. It goes on until this process ends, so a
    /// directory takes the place of the file that Git would write next.
    pub(crate) fn abandon_so_far<D: Dial>(&self, guest: &Guest<D>, agent: &Exec) {
        let script = r#"rm -f "$1" "$1.lock"; mkdir -p "$1.lock""#;
        let _ = run(guest, agent, "/", script, &[&self.so_far_bundle()], SHORT);
    }

    fn so_far_bundle(&self) -> String {
        format!("{}/{}.bundle", self.guest_transfer, so_far())
    }

    fn collect_with<D: Dial>(
        &self,
        script: &str,
        name: &str,
        outputs: &[String],
        guest: &Guest<D>,
        agent: &Exec,
        to: &mut File,
    ) -> Result<Collected> {
        let failed = |e: String| Error::Workspace(format!("fetch the result from the VM: {e}"));
        let outbox = format!("{}/{name}.bundle", self.guest_transfer);
        let most = self.max_result.to_string();
        let mut args = vec![outbox.as_str(), &self.base, &most];
        args.extend(outputs.iter().map(String::as_str));
        let done = run(guest, agent, &self.guest_dir, script, &args, LONG).map_err(failed)?;
        if done.any {
            let limits = Limits {
                bytes: self.max_result,
                time: LONG,
            };
            guest.get_file(&outbox, to, limits).map_err(|e| failed(e.to_string()))?;
        }
        Ok(Collected {
            any: done.any,
            left_behind: done.said.lines().filter_map(note).take(MAX_NOTES).collect(),
        })
    }

    /// Takes the commits in `bundle` over as the branch `branch`. If there is one already it only moves forward; if that
    /// is not possible, or if the user works on it, the commits get a branch `<branch>-2` and so on. `dir` is an empty
    /// directory of the user's. Returns `None` if they are all in the base already.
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
                // This fails on macOS, where `output_within` looks after the memory.
                .args(["-c", r#"ulimit -v "$1" 2>/dev/null; shift; exec git "$@""#, "moat-git"])
                .arg(MEMORY_KIB.to_string());
            if dir == quarantine {
                // Named, because Git can be told not to find a bare repository by itself (safe.bareRepository).
                command.arg("--git-dir").arg(dir);
                command
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null");
            } else {
                command.arg("-C").arg(dir);
            }
            for setting in SAFE {
                command.args(["-c", setting]);
            }
            if dir != quarantine {
                command.args(["-c", NO_EMBEDDED]);
            }
            user::output_within(command.args(args), LONG, Some(MEMORY_KIB)).map_err(failed)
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

        let mut names = (1..=MAX_NAMES).map(|n| {
            if n == 1 {
                branch.to_owned()
            } else {
                format!("{branch}-{n}")
            }
        });
        let (branch, unchanged) = loop {
            let Some(name) = names.next() else {
                return Err(failed(format!("there are too many branches like {branch}")));
            };
            let reference = format!("refs/heads/{name}");
            let there = self
                .ask(&["for-each-ref", "--format=%(objectname) %(worktreepath)", &reference])
                .map_err(failed)?;
            let Some((old, worktree)) = there.split_once(' ') else {
                break (name, false);
            };
            if old == commit {
                break (name, true);
            }
            if worktree.is_empty() && checked(&quarantine, &["merge-base", "--is-ancestor", old, commit]).is_ok() {
                break (name, false);
            }
        };
        let done = |commits| Imported {
            base: self.base.clone(),
            branch: branch.clone(),
            unchanged,
            commit: commit.to_owned(),
            commits,
        };
        if unchanged {
            return Ok(Some(done(new(&self.root)?)));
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
        Ok(Some(done(new(&self.root)?)))
    }
}

/// The policy file in the user's checkout.
const POLICY: &str = "moat.toml";

/// The text of the policy file, if there is one.
fn read_policy(root: &Path) -> Result<Option<String>> {
    let path = root.join(POLICY);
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
            "{} is not a regular file of at most 256 KiB",
            path.display()
        )));
    }
    let mut text = String::new();
    file.take(MAX_POLICY).read_to_string(&mut text).map_err(failed)?;
    Ok(Some(text))
}

/// Adds `rule` to the end of the user's `moat.toml`, with a comment. What is there already stays as it is.
/// Returns the texts before and after.
pub(crate) fn add_rule(root: &Path, rule: &Rule, comment: &str) -> Result<(String, String)> {
    let path = root.join(POLICY);
    let failed = |e| Error::io(&path.display().to_string(), e);
    let before = read_policy(root)?;
    let is_new = before.is_none();
    let before = before.unwrap_or_default();
    let after = with_rule(&before, rule, comment).map_err(|e| Error::Workspace(format!("{POLICY}: {e}")))?;
    let mut options = File::options();
    if is_new {
        options.write(true).create_new(true);
    } else {
        options.append(true).custom_flags(OFlags::NOFOLLOW.bits().cast_signed());
    }
    let mut file = options.open(&path).map_err(failed)?;
    file.write_all(&after.as_bytes()[before.len()..]).map_err(failed)?;
    Ok((before, after))
}

/// For Git in the user's checkout: a directory in it that looks like the inside of a repository is not one, whatever
/// settings it has. It can have come with a clone.
const NO_EMBEDDED: &str = "safe.bareRepository=explicit";

/// Settings for Git when it reads what the guest wrote: check objects, run nothing, and do not take all of the memory.
const SAFE: [&str; 12] = [
    "fetch.fsckObjects=true",
    "transfer.fsckObjects=true",
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "protocol.file.allow=always",
    "safe.bareRepository=all",
    "gc.auto=0",
    "maintenance.auto=false",
    "core.bigFileThreshold=32m",
    "core.packedGitWindowSize=32m",
    "core.packedGitLimit=512m",
    "pack.threads=2",
];

/// A line of [`COLLECT`] in words for the user.
fn note(line: &str) -> Option<String> {
    let (kind, what) = line.split_once(' ')?;
    let what: String = printable(what).chars().take(MAX_NOTE).collect();
    Some(match kind {
        "uncommitted" => format!("not everything that was uncommitted is on the branch: {what}"),
        "nested" => format!("{what} was a Git repository of its own: its files are on the branch, its history is not"),
        "submodule" => format!("the submodule {what} had changes that did not come back"),
        "pending" => "there are changes that are not committed yet. They come back when the session ends".to_owned(),
        "worktree" => format!("the worktree {what} had changes that did not come back"),
        _ => return None,
    })
}

/// What a script in the guest has done.
struct Done {
    /// False if it says that there is nothing new.
    any: bool,
    /// What it has printed, as the guest sent it.
    said: String,
}

/// Runs a shell script in the guest, with the user and the environment of `like`.
fn run<D: Dial>(
    guest: &Guest<D>,
    like: &Exec,
    cwd: &str,
    script: &str,
    args: &[&str],
    time: Duration,
) -> std::result::Result<Done, String> {
    let mut words = vec!["sh", "-c", script, "moat"];
    words.extend(args);
    let exec = Exec {
        args: words.into_iter().map(str::to_owned).collect(),
        cwd: cwd.to_owned(),
        tty: None,
        ..like.clone()
    };
    let limits = Limits { bytes: MAX_SAID, time };
    let done = guest.run(&exec, limits).map_err(|e| e.to_string())?;
    match done.exit.code {
        code @ (0 | NOTHING_NEW) => Ok(Done {
            any: code == 0,
            said: String::from_utf8_lossy(&done.stdout).into_owned(),
        }),
        code => {
            let said = String::from_utf8_lossy(&done.stderr);
            let what = match code {
                // What a shell says about a command that it does not find.
                127 => "the image lacks a program that Moat needs (docs/agents.md)".to_owned(),
                _ => format!("exit code {code} in the guest"),
            };
            Err(format!("{what}: {}", printable(said.trim())))
        }
    }
}

/// Several commands can do this at the same time.
fn so_far() -> String {
    format!("so-far-{}", std::process::id())
}

/// Makes the directory for the workspace, for the user of `agent`.
pub(crate) fn make_dir<D: Dial>(guest: &Guest<D>, agent: &Exec) -> Result<()> {
    prepare(guest, &Exec::default(), MAKE_DIR, &[GUEST_DIR, &agent.user])
}

/// Writes a file that everybody can read, as the user of `like`, unless the image has one there.
pub(crate) fn write_default<D: Dial>(guest: &Guest<D>, like: &Exec, path: &str, content: &str) -> Result<()> {
    let script = r#"if [ ! -e "$1" ]; then mkdir -p "${1%/*}"; printf '%s' "$2" >"$1"; chmod 644 "$1"; fi"#;
    prepare(guest, like, script, &[path, content])
}

/// Kills everything in the guest but `moat-init`.
pub(crate) fn stop<D: Dial>(guest: &Guest<D>) -> Result<()> {
    run(guest, &Exec::default(), "/", STOP, &[], STOP_TIME)
        .map(drop)
        .map_err(|e| Error::Guest(format!("stop what runs in the guest: {e}")))
}

/// Runs a shell script in the guest that prepares something for the agent.
pub(crate) fn prepare<D: Dial>(guest: &Guest<D>, agent: &Exec, script: &str, args: &[&str]) -> Result<()> {
    run(guest, agent, "/", script, args, LONG)
        .map(drop)
        .map_err(|e| Error::Guest(format!("prepare the guest: {e}")))
}

/// Removes a file, or a directory with everything in it, if it is there.
pub(crate) fn remove(path: &Path) {
    if fs::remove_dir_all(path).is_err() {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) mod tests;
