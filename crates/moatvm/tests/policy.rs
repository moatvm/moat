//! `moat run` asks before it uses the `moat.toml` of a repository. These sessions end before there is a VM, because there
//! are no parts to make one of. So `make test` runs them.

#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]
#![cfg(any(target_os = "linux", target_os = "macos"))]

#[allow(dead_code, reason = "most of it is for tests with a VM")]
mod common;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::Terminal;

const OPEN: &str = "[network]\nmode = \"allow\"\n";
/// What Moat says once it has gone on after the question.
const WENT_ON: &str = "no-parts does not exist";
const STOPPED: &str = "nothing was started";
const QUESTION: &str = "Use it?";
const LIMIT: Duration = Duration::from_secs(30);

struct Cloned(PathBuf);

impl Cloned {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("moat-policy-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("mkdir");
        let script = "git init -q repository; cd repository
            git -c user.name=J -c user.email=j@example.com commit -q --allow-empty -m start";
        let status = Command::new("sh").args(["-ec", script]).current_dir(&dir).status();
        assert!(status.expect("sh").success());
        Self(dir)
    }

    fn policy(&self, text: &str) {
        fs::write(self.0.join("repository/moat.toml"), text).expect("write");
    }

    fn moat(&self, options: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_moat"));
        command
            .args(["run", "shell"])
            .args(options)
            .current_dir(self.0.join("repository"))
            .env("MOAT_STATE_DIR", self.0.join("state"))
            .env("MOAT_LIB_DIR", self.0.join("no-parts"));
        command
    }

    fn in_a_script(&self, options: &[&str]) -> String {
        let Output { status, stderr, .. } = self.moat(options).stdin(Stdio::null()).output().expect("moat");
        assert_eq!(status.code(), Some(125));
        String::from_utf8_lossy(&stderr).into_owned()
    }

    /// Runs it at a terminal and types `answer` after the question, if there is one.
    fn at_a_terminal(&self, answer: Option<&str>) -> String {
        let mut user = Terminal::new(24, 80, self.moat(&[])).beside_sessions();
        if let Some(answer) = answer {
            user.wait_for(QUESTION);
            user.type_in(answer.as_bytes());
        }
        assert_eq!(user.finish(LIMIT).code(), Some(125), "{:?}", user.text());
        user.text()
    }
}

impl Drop for Cloned {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn nothing_starts_in_a_script_without_a_yes() {
    let cloned = Cloned::new("script");
    assert!(cloned.in_a_script(&[]).contains(WENT_ON), "there is no file");
    cloned.policy(OPEN);
    let said = cloned.in_a_script(&[]);
    assert!(
        said.contains("nobody has agreed") && said.contains("! mode    allow"),
        "{said}"
    );
    assert!(!said.contains(WENT_ON), "{said}");
    for _ in 0..2 {
        assert!(cloned.in_a_script(&["--trust-policy"]).contains(WENT_ON));
    }
    // That was for those sessions only.
    assert!(cloned.in_a_script(&[]).contains("nobody has agreed"));
    cloned.policy("[[network.rule]]\nhost = \"a.example\"\naction = \"deny\"\n");
    assert!(cloned.in_a_script(&[]).contains(WENT_ON), "it opens nothing");
}

#[test]
fn the_user_is_asked_once_for_each_policy() {
    let cloned = Cloned::new("terminal");
    cloned.policy(OPEN);
    for no in ["\r", "n\r", "\u{4}"] {
        let said = cloned.at_a_terminal(Some(no));
        assert!(said.contains(STOPPED) && !said.contains(WENT_ON), "{no:?}: {said}");
    }
    let said = cloned.at_a_terminal(Some("w\r"));
    assert!(said.contains(WENT_ON), "{said}");
    let said = cloned.at_a_terminal(Some("y\r"));
    assert!(said.contains("is new") && said.contains(WENT_ON), "{said}");

    let said = cloned.at_a_terminal(None);
    assert!(!said.contains(QUESTION) && said.contains(WENT_ON), "{said}");
    assert!(cloned.in_a_script(&[]).contains(WENT_ON));

    cloned.policy(&format!("{OPEN}presets = [\"npm\"]\n"));
    let said = cloned.at_a_terminal(Some("\r"));
    assert!(
        said.contains("has changed") && said.contains("+  preset  npm"),
        "{said}"
    );
}

/// Keys that were meant for the shell, or that somebody was made to type ahead.
#[test]
fn what_was_typed_before_the_question_is_no_answer() {
    let cloned = Cloned::new("ahead");
    cloned.policy(OPEN);
    let mut user = Terminal::new(24, 80, cloned.moat(&[])).beside_sessions();
    user.type_in(b"y\r");
    user.wait_for(QUESTION);
    std::thread::sleep(Duration::from_millis(500));
    user.type_in(b"\r");
    assert_eq!(user.finish(LIMIT).code(), Some(125));
    assert!(user.text().contains(STOPPED), "{:?}", user.text());
}

/// It goes to the session process as a whole.
#[test]
fn a_large_policy_is_passed_on() {
    let cloned = Cloned::new("large");
    let line = format!("# {}\n", "\"\\".repeat(500));
    cloned.policy(&format!("{OPEN}{}", line.repeat(260)));
    let said = cloned.at_a_terminal(Some("y\r"));
    assert!(said.contains(WENT_ON), "{said}");
    cloned.policy(&format!("{OPEN}{}", line.repeat(270)));
    let said = cloned.at_a_terminal(None);
    assert!(said.contains("at most 256 KiB"), "{said}");
}
