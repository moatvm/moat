//! Which policies the user has agreed to.
//!
//! `moat.toml` comes with the repository, so somebody else can have written it, or the agent on a branch that was merged.
//! What it opens counts only once the user has said yes to it: to this policy, in this repository. The answers are in
//! Moat's own directory, where nothing in a VM gets to. `docs/policy.md` says why.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use moatvm_policy::{Mode, Policy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Repository, Result, state};

/// How many policies of a repository are remembered, for those who go back and forth between branches.
const MAX_AGREED: usize = 16;
/// More than so many of the largest files need.
const MAX_FILE: u64 = 16 << 20;

/// The policies the user has agreed to in one repository.
pub struct Agreements {
    state: PathBuf,
    file: PathBuf,
    content: Content,
}

#[derive(Default, Serialize, Deserialize)]
struct Content {
    /// For people who look at the file.
    repository: String,
    /// The texts of the files, the last one at the end.
    agreed: Vec<String>,
}

/// The policy in the text of a `moat.toml`, without what the caller adds. Two texts with the same one are the same to the
/// user, whatever their comments say.
pub fn policy_of(text: &str) -> Result<Policy> {
    Policy::from_toml(text, Mode::Deny).map_err(|e| Error::Invalid(format!("moat.toml: {e}")))
}

impl Agreements {
    /// Reads those for `repository` in the directory [`Machine::state`](crate::Machine::state). All worktrees of a
    /// repository have the same.
    pub fn of(repository: &Repository, state: &Path) -> Result<Self> {
        let git = repository.common_dir()?;
        let name: String = Sha256::digest(git.as_os_str().as_encoded_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let file = state::policies(state)?.join(format!("{name}.json"));
        let mut content = read(&file).map_err(|e| Error::io(&file.display().to_string(), e))?;
        content.repository = git.display().to_string();
        Ok(Self {
            state: state.to_owned(),
            file,
            content,
        })
    }

    /// Whether this policy needs no question: it opens nothing, or the user has agreed to it.
    pub fn cover(&self, policy: &Policy) -> bool {
        !policy.opens() || self.policies().any(|agreed| agreed.terms() == policy.terms())
    }

    /// The one the user has agreed to last.
    pub fn last(&self) -> Option<Policy> {
        self.policies().last()
    }

    fn policies(&self) -> impl Iterator<Item = Policy> {
        // An older Moat could have understood something that this one does not. Then it asks again.
        self.content.agreed.iter().filter_map(|text| policy_of(text).ok())
    }

    /// Remembers that the user has agreed to the policy in `text`.
    pub fn add(&mut self, text: &str) -> Result<()> {
        let agreed = &mut self.content.agreed;
        agreed.retain(|other| other != text);
        agreed.push(text.to_owned());
        agreed.drain(..agreed.len().saturating_sub(MAX_AGREED));
        state::prepare(&self.state)?;
        write(&self.file, &self.content)
            .map_err(|e| Error::io(&format!("remember the policy in {}", self.file.display()), e))
    }
}

/// After a rule was added to the policy in `before`, because the user has said yes to it. That was no yes to the rest of
/// the file. So `after` needs no question only if `before` needed none.
pub(crate) fn carry_over(repository: &Repository, state: &Path, before: &str, after: &str) -> Result<()> {
    let mut agreements = Agreements::of(repository, state)?;
    if agreements.cover(&policy_of(before)?) {
        agreements.add(after)?;
    }
    Ok(())
}

/// A file that is broken has no answers in it, so the user is asked again.
fn read(file: &Path) -> io::Result<Content> {
    let mut text = Vec::new();
    match File::open(file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Content::default()),
        file => file?.take(MAX_FILE).read_to_end(&mut text)?,
    };
    Ok(serde_json::from_slice(&text).unwrap_or_default())
}

/// Another session can read the file at any time, so it is replaced as a whole.
fn write(file: &Path, content: &Content) -> io::Result<()> {
    let new = file.with_extension(format!("{}.new", std::process::id()));
    let _ = fs::remove_file(&new);
    let mut out = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    let written = out
        .write_all(&serde_json::to_vec(content)?)
        .and_then(|()| fs::rename(&new, file));
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use super::*;
    use crate::User;

    const NPM: &str = "[network]\npresets = [\"npm\"]\n";
    const OPEN: &str = "[network]\nmode = \"allow\"\n";

    struct Setup(PathBuf);

    impl Setup {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("moat-agreed-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).expect("mkdir");
            let setup = Self(dir);
            setup.sh("for r in one two; do git init -q $r; cd $r; git config user.name J; git config user.email j@example.com
                git commit -q --allow-empty -m start; cd ..; done
                git -C one worktree add -q ../tree -b feature");
            setup
        }

        fn sh(&self, script: &str) {
            let status = Command::new("sh").args(["-ec", script]).current_dir(&self.0).status();
            assert!(status.expect("sh").success(), "{script}");
        }

        fn state(&self) -> PathBuf {
            self.0.join("state")
        }

        fn open(&self, repository: &str) -> Agreements {
            let user = User::current().expect("user");
            let repository = Repository::open(&self.0.join(repository), user).expect("repository");
            Agreements::of(&repository, &self.state()).expect("agreements")
        }

        fn covers(&self, repository: &str, text: &str) -> bool {
            self.open(repository).cover(&policy_of(text).expect(text))
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_yes_is_for_one_policy_in_one_repository() {
        let setup = Setup::new("yes");
        assert!(!setup.covers("one", NPM));
        assert!(!setup.state().exists(), "looking changes nothing");
        setup.open("one").add(NPM).expect("add");
        for (repository, text, want) in [
            ("one", NPM, true),
            ("tree", NPM, true),
            ("two", NPM, false),
            ("one", "# ours\n[network]\npresets = ['npm']", true),
            ("one", OPEN, false),
            (
                "one",
                &format!("{NPM}[[network.rule]]\nhost = 'a.example'\naction = 'deny'\n"),
                false,
            ),
            // These open nothing.
            ("two", "", true),
            ("two", "[[network.rule]]\nhost = 'a.example'\naction = 'deny'\n", true),
        ] {
            assert_eq!(setup.covers(repository, text), want, "{repository} {text:?}");
        }
        // Back to a policy from before, as with another branch.
        setup.open("one").add(OPEN).expect("add");
        assert!(setup.covers("one", NPM) && setup.covers("one", OPEN));
        assert_eq!(setup.open("one").last(), policy_of(OPEN).ok());
    }

    #[test]
    fn a_rule_from_a_question_is_agreed_to_but_not_the_rest() {
        let setup = Setup::new("rule");
        let rule = "[[network.rule]]\nhost = 'docs.rs'\naction = 'allow'\n";
        let user = User::current().expect("user");
        let repository = Repository::open(&setup.0.join("one"), user).expect("repository");
        let carry_over = |before: &str| {
            let after = format!("{before}{rule}");
            super::carry_over(&repository, &setup.state(), before, &after).expect("carry over");
            setup.covers("one", &after)
        };
        // The user went on without this file, or used it for one session only.
        assert!(!carry_over(OPEN));
        assert!(carry_over(""));
        setup.open("one").add(NPM).expect("add");
        assert!(carry_over(NPM));
    }

    #[test]
    fn the_oldest_are_forgotten_and_a_broken_file_has_none() {
        let setup = Setup::new("old");
        let text = |i: usize| format!("[[network.rule]]\nhost = 'h{i}.example'\naction = 'allow'\n");
        let mut agreements = setup.open("one");
        for i in 0..=MAX_AGREED {
            agreements.add(&text(i)).expect("add");
        }
        assert!(!setup.covers("one", &text(0)));
        assert!(setup.covers("one", &text(1)) && setup.covers("one", &text(MAX_AGREED)));

        let mode = |path: &Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(&agreements.file), 0o600);
        let dir = agreements.file.parent().expect("a directory");
        assert_eq!((mode(dir), fs::read_dir(dir).expect("read").count()), (0o700, 1));

        fs::write(&agreements.file, "{").expect("write");
        assert!(!setup.covers("one", &text(1)));
    }

    /// Somebody else could have said yes there.
    #[test]
    fn a_directory_that_others_can_write_to_is_refused() {
        let setup = Setup::new("others");
        setup.open("one").add(NPM).expect("add");
        let dir = setup.state().join("policies");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).expect("chmod");
        let repository = Repository::open(&setup.0.join("one"), User::current().expect("user")).expect("repository");
        assert!(Agreements::of(&repository, &setup.state()).is_err());
    }
}
