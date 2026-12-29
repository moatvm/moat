//! Staying signed in to a subscription: which repositories the user wants that for, and how an agent gets its sign-in and
//! leaves it for the next session.
//!
//! The sign-in is on a small disk that only VMs read and write. Nothing here looks at it: this code knows the number of
//! the disk and the key for it, and has `moat-init` in the VM copy one file from it and back. `docs/sign-ins.md` says why.

use std::fs;
use std::io;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::time::Duration;

use moatvm_proto::Exec;
use moatvm_proto::host::{Dial, Guest, Limits};
use moatvm_proto::seal::{self, Key};
use serde::{Deserialize, Serialize};

use crate::agent::Provider;
use crate::agent::secret;
use crate::{Error, Repository, Result, files, state};

/// The disk in the VM: the first one after those of the root file system.
const DISK: &str = "/dev/vdc";
/// How long the copy may take.
const TIME: Duration = Duration::from_secs(10);
/// It is also a program that encrypts the file and decrypts it, because an image may have no such program.
const MOAT_INIT: &str = "/sbin/moat-init";

/// Lets the agent use the disk, as root. In the VM that keeps nobody from anything: root there may be the attacker too.
const OPEN: &str = r#"chmod 666 "$2""#;
/// Writes the file with what is on the disk, as the agent's user. `$file` is set. Arguments: `moat-init`, the disk.
const HAND_OVER: &str = r#"exec "$1" unseal "$2" "$file""#;
/// Writes the file to the disk. Same user, variable and arguments.
const TAKE_BACK: &str = r#"exec "$1" seal "$file" "$2""#;

/// What [`SignIn::forget_all`] has done.
#[derive(Debug)]
pub struct Forgotten {
    /// Those whose disks have to be removed.
    pub sign_ins: Vec<SignIn>,
    /// Whether the key is gone as well. Without the disks it is good for nothing, and the next one is another one.
    pub key: Result<()>,
}

/// A sign-in that is kept for one repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignIn {
    /// For people who look at the file.
    repository: String,
    provider: Provider,
    /// What the disk is called. It is random, so that a new one is never an old one.
    disk: NonZeroU64,
}

impl SignIn {
    /// The one that the user wants to be kept for this repository, if there is one. `state` is the directory
    /// [`Machine::state`](crate::Machine::state). All worktrees of a repository have the same.
    pub fn of(repository: &Repository, provider: Provider, state: &Path) -> Result<Option<Self>> {
        let file = file(&repository.common_dir()?, provider, state)?;
        let kept: Option<Self> = state::read(&file).map_err(|e| Error::io(&file.display().to_string(), e))?;
        Ok(kept.filter(|kept| kept.provider == provider))
    }

    /// Remembers that the user wants the sign-in to be kept, from the next session on.
    pub fn keep(repository: &Repository, provider: Provider, state: &Path) -> Result<Self> {
        let git = repository.common_dir()?;
        let file = file(&git, provider, state)?;
        state::prepare(state)?;
        // The user can say yes at two terminals. Then both get the same one.
        let _sign_ins = lock(state)?;
        if let Some(sign_in) = Self::of(repository, provider, state)? {
            return Ok(sign_in);
        }
        let failed = |e| Error::io(&format!("remember the sign-in in {}", file.display()), e);
        let sign_in = Self {
            repository: git.display().to_string(),
            provider,
            // Zero would be no disk.
            disk: NonZeroU64::MIN.saturating_add(u64::from_ne_bytes(files::random().map_err(failed)?)),
        };
        state::write(&file, &sign_in).map_err(failed)?;
        Ok(sign_in)
    }

    /// All that the user wants to be kept, by repository.
    pub fn all(state: &Path) -> Result<Vec<Self>> {
        let mut all: Vec<Self> = records(state)?
            .iter()
            .filter_map(|file| state::read(file).ok().flatten())
            .collect();
        all.sort_by(|a, b| (&a.repository, a.provider).cmp(&(&b.repository, b.provider)));
        Ok(all)
    }

    /// Forgets that the user wants any to be kept, and the key for the disks. The disks have to be removed after that: on
    /// macOS with `forget_disk`, on Linux by `moat-vmd`, which has them. A session that runs has its key already.
    pub fn forget_all(state: &Path) -> Result<Forgotten> {
        if !state::sign_ins(state)?.exists() {
            return Ok(Forgotten {
                sign_ins: Vec::new(),
                key: Ok(()),
            });
        }
        // Otherwise somebody who says yes now could get the old key.
        let _sign_ins = lock(state)?;
        let sign_ins = Self::all(state)?;
        for file in records(state)? {
            fs::remove_file(&file).map_err(|e| Error::io(&format!("remove {}", file.display()), e))?;
        }
        Ok(Forgotten {
            sign_ins,
            key: secret::forget(state).map_err(|e| Error::io("remove the key for the sign-ins", e)),
        })
    }

    /// Whether the user still wants this one to be kept.
    pub(crate) fn is_wanted(&self, repository: &Repository, state: &Path) -> bool {
        Self::of(repository, self.provider, state).is_ok_and(|kept| kept.as_ref() == Some(self))
    }

    /// The directory of Git in the repository.
    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub fn provider(&self) -> Provider {
        self.provider
    }

    /// What the disk is called.
    pub fn number(&self) -> NonZeroU64 {
        self.disk
    }
}

/// Removes a disk. A VM that runs goes on with it, but then it is gone with the VM.
#[cfg(target_os = "macos")]
pub fn forget_disk(state: &Path, sign_in: &SignIn) -> Result<()> {
    moatvm_vm::kept::forget(&disks(state)?, sign_in.disk.get())
        .map(drop)
        .map_err(|e| Error::io("remove a sign-in", e))
}

/// Where the disks are. It fails if others could have put some there.
#[cfg(target_os = "macos")]
pub(crate) fn disks(state: &Path) -> Result<PathBuf> {
    Ok(state::sign_ins(state)?.join("disks"))
}

fn lock(state: &Path) -> Result<fs::File> {
    state::lock_sign_ins(state).map_err(|e| Error::io("lock the sign-ins", e))
}

fn file(git: &Path, provider: Provider, state: &Path) -> Result<PathBuf> {
    let provider = match provider {
        Provider::Anthropic => "anthropic",
        Provider::OpenAi => "openai",
    };
    Ok(state::sign_ins(state)?.join(format!("{}-{provider}.json", state::name_for(git))))
}

/// The files in which the sign-ins are written down.
fn records(state: &Path) -> Result<Vec<PathBuf>> {
    let dir = state::sign_ins(state)?;
    let failed = |e| Error::io(&dir.display().to_string(), e);
    let entries = match fs::read_dir(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries.map_err(failed)?,
    };
    let mut records = Vec::new();
    for entry in entries {
        let path = entry.map_err(failed)?.path();
        if path.extension().is_some_and(|extension| extension == "json") {
            records.push(path);
        }
    }
    Ok(records)
}

/// Copies the sign-in between the disk and the agent. It has the key, so that only VMs see what is on the disk.
pub(crate) struct Keeper {
    provider: Provider,
    key: Key,
}

impl Keeper {
    /// macOS may have to ask the user whether Moat can have the key. Then this calls `ask`, or fails if there is none.
    pub fn new(sign_in: &SignIn, state: &Path, ask: Option<&dyn Fn()>) -> io::Result<Self> {
        Ok(Self {
            provider: sign_in.provider,
            key: secret::for_disk(state, sign_in.disk.get(), ask)?,
        })
    }

    /// Gives the agent the sign-in that is on the disk, if there is one. Returns false if it was encrypted with another key,
    /// or if somebody has changed it: then the user has to sign in again, and that is kept.
    pub fn hand_over<D: Dial>(&self, guest: &Guest<D>, agent: &Exec) -> io::Result<bool> {
        run(guest, &Exec::default(), OPEN, [MOAT_INIT, DISK])?;
        self.copy(guest, agent, HAND_OVER, [MOAT_INIT, DISK])
    }

    /// Leaves the agent's sign-in on the disk for the next session, or nothing if the user has signed out. Nothing else may
    /// run in the guest any more.
    pub fn take_back<D: Dial>(&self, guest: &Guest<D>, agent: &Exec) -> io::Result<()> {
        self.copy(guest, agent, TAKE_BACK, [MOAT_INIT, DISK]).map(drop)
    }

    fn copy<D: Dial>(&self, guest: &Guest<D>, agent: &Exec, script: &str, args: [&str; 2]) -> io::Result<bool> {
        let mut exec = agent.clone();
        exec.env.insert(seal::KEY_VARIABLE.to_owned(), seal::format(&self.key));
        run(
            guest,
            &exec,
            &format!("file={}\n{script}", self.provider.sign_in_file()),
            args,
        )
    }
}

/// Runs a script in the guest. What it prints is not in the error, because the guest could say anything. Returns false for
/// [`seal::NOT_OPENED`].
fn run<D: Dial>(guest: &Guest<D>, like: &Exec, script: &str, args: [&str; 2]) -> io::Result<bool> {
    let exec = Exec {
        args: ["sh", "-c", script, "moat", args[0], args[1]]
            .map(str::to_owned)
            .to_vec(),
        cwd: "/".to_owned(),
        tty: None,
        ..like.clone()
    };
    let limits = Limits {
        bytes: 4096,
        time: TIME,
    };
    match guest.run(&exec, limits).map_err(io::Error::other)?.exit.code {
        0 => Ok(true),
        seal::NOT_OPENED => Ok(false),
        seal::TOO_LARGE => Err(io::Error::other(format!("it is larger than {} KiB", seal::MAX >> 10))),
        seal::HAS_ITS_OWN => Err(io::Error::other(
            "the image or the setup has brought one. The kept one stays as it is",
        )),
        code => Err(io::Error::other(format!("exit code {code} in the guest"))),
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::process::Command;

    use rustix::process::{getegid, geteuid};

    use super::*;
    use crate::User;
    use crate::workspace::tests::guest;

    /// Homes of agents, a disk, and repositories. It is gone after the test.
    struct Setup(PathBuf);

    impl Setup {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("moat-sign-ins-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).expect("mkdir");
            fs::write(dir.join("disk"), vec![0; 1 << 20]).expect("write");
            Self(dir)
        }

        /// The agent of a new VM.
        fn agent(&self, home: &str) -> Exec {
            let home = self.0.join(home);
            fs::create_dir_all(&home).expect("mkdir");
            Exec {
                user: format!("{}:{}", geteuid(), getegid()),
                env: [("HOME".to_owned(), home.display().to_string())].into(),
                ..Exec::default()
            }
        }

        fn copy(&self, provider: Provider, agent: &Exec, script: &str) -> io::Result<bool> {
            self.copy_with([1; 32], provider, agent, script)
        }

        fn copy_with(&self, key: Key, provider: Provider, agent: &Exec, script: &str) -> io::Result<bool> {
            // There is no `moat-init` here, but this program has its code.
            let init = self.0.join("moat-init");
            let this = std::env::current_exe().expect("this program");
            let text = format!(
                "#!/bin/sh\nMOAT_TEST_SEAL=\"$1\n$2\n$3\" exec '{}' --exact agent::sign_ins::tests::moat_init --nocapture\n",
                this.display()
            );
            if !init.exists() {
                fs::write(&init, text).expect("write");
                fs::set_permissions(&init, PermissionsExt::from_mode(0o755)).expect("chmod");
            }
            let args = [init, self.0.join("disk")].map(|path| path.display().to_string());
            Keeper { provider, key }.copy(&guest(), agent, script, [&args[0], &args[1]])
        }

        fn disk(&self) -> Vec<u8> {
            fs::read(self.0.join("disk")).expect("read")
        }

        fn repository(&self, name: &str) -> Repository {
            Repository::open(&self.0.join(name), User::current().expect("user")).expect("repository")
        }

        fn state(&self) -> PathBuf {
            self.0.join("state")
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Not a test: what [`Setup::copy`] runs in the guest.
    #[test]
    fn moat_init() {
        if let Ok(args) = std::env::var("MOAT_TEST_SEAL") {
            let args: Vec<_> = ["moat-init"]
                .into_iter()
                .chain(args.lines())
                .map(str::to_owned)
                .collect();
            std::process::exit(moatvm_init::seal::main(&args).expect("a command").into());
        }
    }

    #[test]
    fn the_next_agent_gets_the_file_and_nothing_else() {
        for (provider, path) in [
            (Provider::Anthropic, ".claude/.credentials.json"),
            (Provider::OpenAi, ".codex/auth.json"),
        ] {
            let setup = Setup::new(path.rsplit('/').next().expect("a name"));
            let first = setup.agent("first");
            setup.copy(provider, &first, HAND_OVER).expect("an empty disk");
            let file = setup.0.join("first").join(path);
            let dir = file.parent().expect("a directory");
            assert!(!dir.exists(), "nothing is there, so nothing is made");
            fs::create_dir(dir).expect("mkdir");
            fs::write(dir.join("settings.json"), "a hook").expect("write");
            fs::write(&file, "{\"token\": \"long\"}\n").expect("write");
            setup.copy(provider, &first, TAKE_BACK).expect("take back");
            fs::write(&file, "{}\n").expect("write");
            setup.copy(provider, &first, TAKE_BACK).expect("take back");
            assert!(!setup.disk().windows(5).any(|part| part == b"token"));

            let next = setup.agent("next");
            setup.copy(provider, &next, HAND_OVER).expect("hand over");
            let file = setup.0.join("next").join(path);
            assert_eq!(fs::read_to_string(&file).expect("read"), "{}\n");
            let dir = file.parent().expect("a directory");
            assert_eq!(fs::read_dir(dir).expect("read").count(), 1);
            for (path, mode) in [(dir, 0o700), (&file, 0o600)] {
                assert_eq!(fs::metadata(path).expect("metadata").mode() & 0o777, mode);
            }
        }
    }

    #[test]
    fn an_agent_with_a_directory_of_its_own() {
        let setup = Setup::new("own");
        let mut agent = setup.agent("first");
        let dir = setup.0.join("some where").display().to_string();
        agent.env.insert("CLAUDE_CONFIG_DIR".to_owned(), dir.clone());
        fs::create_dir(&dir).expect("mkdir");
        fs::write(Path::new(&dir).join(".credentials.json"), "token").expect("write");
        setup.copy(Provider::Anthropic, &agent, TAKE_BACK).expect("take back");
        fs::remove_dir_all(&dir).expect("remove");
        setup.copy(Provider::Anthropic, &agent, HAND_OVER).expect("hand over");
        let content = fs::read_to_string(Path::new(&dir).join(".credentials.json"));
        assert_eq!(content.expect("read"), "token");
    }

    #[test]
    fn who_has_signed_out_stays_signed_out() {
        let setup = Setup::new("out");
        fs::write(setup.0.join("disk"), vec![b'x'; 1 << 20]).expect("write");
        let agent = setup.agent("home");
        setup.copy(Provider::Anthropic, &agent, TAKE_BACK).expect("take back");
        let next = setup.agent("next");
        assert!(setup.copy(Provider::Anthropic, &next, HAND_OVER).expect("hand over"));
        assert!(!setup.0.join("next/.claude").exists());
    }

    /// The key was lost, or somebody has written to the disk. The user is told, and can sign in again.
    #[test]
    fn a_disk_that_nobody_can_open_is_used_again() {
        let setup = Setup::new("lost");
        let agent = setup.agent("home");
        let file = setup.0.join("home/.claude/.credentials.json");
        let copy = |byte, script| {
            setup
                .copy_with([byte; 32], Provider::Anthropic, &agent, script)
                .expect("copy")
        };
        fs::write(setup.0.join("disk"), vec![b'x'; 1 << 20]).expect("write");
        assert!(!copy(1, HAND_OVER) && !file.exists());
        fs::create_dir(file.parent().expect("a directory")).expect("mkdir");
        fs::write(&file, "token").expect("write");
        copy(1, TAKE_BACK);
        fs::remove_file(&file).expect("remove");
        assert!(!copy(2, HAND_OVER) && !file.exists());
        assert!(copy(1, HAND_OVER) && file.exists());
    }

    #[test]
    fn a_file_of_the_image_is_left_alone() {
        let setup = Setup::new("image");
        fs::write(setup.0.join("disk"), "from the disk").expect("write");
        let agent = setup.agent("home");
        let file = setup.0.join("home/.claude/.credentials.json");
        fs::create_dir(file.parent().expect("a directory")).expect("mkdir");
        fs::write(&file, "from the image").expect("write");
        // An error, so that the image's does not come to the disk at the end.
        let error = setup
            .copy(Provider::Anthropic, &agent, HAND_OVER)
            .expect_err("there is one");
        assert!(error.to_string().contains("the image or the setup"), "{error}");
        assert_eq!(fs::read_to_string(&file).expect("read"), "from the image");
    }

    /// What the agent puts in place of the file ends the copy, and says nothing of what is in it.
    #[test]
    fn what_is_not_a_small_file_is_not_kept() {
        let setup = Setup::new("large");
        let agent = setup.agent("home");
        let file = setup.0.join("home/.claude/.credentials.json");
        fs::create_dir(file.parent().expect("a directory")).expect("mkdir");
        let largest = vec![b'x'; seal::MAX];
        fs::write(&file, &largest).expect("write");
        setup.copy(Provider::Anthropic, &agent, TAKE_BACK).expect("the largest");
        let before = setup.disk();
        fs::write(&file, vec![b'y'; seal::MAX + 1]).expect("write");
        let error = setup
            .copy(Provider::Anthropic, &agent, TAKE_BACK)
            .expect_err("too large");
        assert_eq!(error.to_string(), "it is larger than 64 KiB");
        assert_eq!(setup.disk(), before, "the one from before is still there");
        fs::remove_file(&file).expect("remove");
        setup.copy(Provider::Anthropic, &agent, HAND_OVER).expect("hand over");
        assert_eq!(fs::read(&file).expect("read"), largest);

        // It never ends, and is no file.
        fs::remove_file(&file).expect("remove");
        symlink("/dev/zero", &file).expect("link");
        setup
            .copy(Provider::Anthropic, &agent, TAKE_BACK)
            .expect("nothing to keep");
        assert!(setup.disk().iter().all(|&b| b == 0));
    }

    #[test]
    fn a_yes_is_for_one_provider_in_one_repository() {
        let setup = Setup::new("yes");
        let script = "for r in one two; do git init -q $r; git -C $r -c user.name=J -c user.email=j@example.com \
                      commit -q --allow-empty -m start; done; git -C one worktree add -q ../tree -b feature";
        let made = Command::new("sh").args(["-ec", script]).current_dir(&setup.0).status();
        assert!(made.expect("sh").success());
        let state = setup.state();
        let of = |name: &str, provider| SignIn::of(&setup.repository(name), provider, &state).expect("read");
        assert_eq!(of("one", Provider::Anthropic), None);
        assert!(SignIn::all(&state).expect("list").is_empty() && !state.exists());

        let kept = SignIn::keep(&setup.repository("one"), Provider::Anthropic, &state).expect("keep");
        assert_eq!(of("one", Provider::Anthropic), Some(kept.clone()));
        assert_eq!(of("tree", Provider::Anthropic), Some(kept.clone()));
        assert_eq!(of("one", Provider::OpenAi), None);
        assert_eq!(of("two", Provider::Anthropic), None);

        // Somebody has said yes at another terminal meanwhile.
        let twice = SignIn::keep(&setup.repository("tree"), Provider::Anthropic, &state).expect("keep");
        assert_eq!(twice, kept);
        assert!(kept.is_wanted(&setup.repository("one"), &state));

        let other = SignIn::keep(&setup.repository("two"), Provider::OpenAi, &state).expect("keep");
        assert_ne!(other.number(), kept.number());
        let all = [kept.clone(), other];
        assert_eq!(SignIn::all(&state).expect("list"), all);
        let dir = state.join("sign-ins");
        assert_eq!(fs::metadata(&dir).expect("metadata").mode() & 0o777, 0o700);

        let old = secret::for_disk(&state, 1, None).expect("key");
        let forgotten = SignIn::forget_all(&state).expect("forget");
        assert!(forgotten.sign_ins == all && forgotten.key.is_ok());
        assert_ne!(secret::for_disk(&state, 1, None).expect("key"), old);
        assert!(!kept.is_wanted(&setup.repository("one"), &state));
        assert_eq!(of("one", Provider::Anthropic), None);
        // After that nobody comes back to a disk from before, even if it is still there.
        let again = SignIn::keep(&setup.repository("one"), Provider::Anthropic, &state).expect("keep");
        assert_ne!(again.number(), kept.number());

        // Somebody else could have written there which disk it is.
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o777)).expect("chmod");
        assert!(SignIn::of(&setup.repository("one"), Provider::Anthropic, &state).is_err());
    }

    #[test]
    fn a_broken_record_is_none() {
        let setup = Setup::new("broken");
        let git = setup.0.join("git");
        state::prepare(&setup.state()).expect("prepare");
        let file = file(&git, Provider::Anthropic, &setup.state()).expect("a path");
        for text in ["{", "null", r#"{"repository":"/a","provider":"Anthropic","disk":0}"#] {
            fs::write(&file, text).expect("write");
            assert!(SignIn::all(&setup.state()).expect("list").is_empty(), "{text}");
        }
        assert!(SignIn::forget_all(&setup.state()).expect("forget").sign_ins.is_empty() && !file.exists());
    }
}
