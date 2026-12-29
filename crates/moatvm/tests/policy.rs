//! `moat run` asks before it uses the `moat.toml` of a repository, and before it keeps a sign-in, and runs nothing that
//! came with the repository. These sessions end before there is a VM, because there are no parts to make one of. So `make
//! test` runs them.

#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]
#![cfg(any(target_os = "linux", target_os = "macos"))]

#[allow(dead_code, reason = "most of it is for tests with a VM")]
mod common;

use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use common::Terminal;
use rustix::process::Signal;
use rustix::termios::tcgetattr;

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
        self.command(&[&["run", "shell"], options].concat())
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_moat"));
        command
            .args(args)
            .current_dir(self.0.join("repository"))
            .env("MOAT_STATE_DIR", self.0.join("state"))
            .env("MOAT_LIB_DIR", self.0.join("no-parts"))
            .env("TERM", "xterm-256color")
            .env_remove("NO_COLOR");
        command
    }

    fn in_a_script(&self, options: &[&str]) -> String {
        let Output { status, stderr, .. } = self.moat(options).stdin(Stdio::null()).output().expect("moat");
        assert_eq!(status.code(), Some(125));
        String::from_utf8_lossy(&stderr).into_owned()
    }

    /// Runs it at a terminal and types `answer` after the question, if there is one.
    fn at_a_terminal(&self, answer: Option<&str>) -> String {
        let answer = answer.map(|answer| (QUESTION, answer));
        Self::answered(self.moat(&[]), answer.as_slice())
    }

    /// Runs a command at a terminal, and types what comes after each question.
    fn answered(command: Command, answers: &[(&str, &str)]) -> String {
        let mut user = Terminal::new(24, 80, command).beside_sessions();
        for (question, answer) in answers {
            user.wait_for(question);
            user.type_in(answer.as_bytes());
        }
        assert_eq!(user.finish(LIMIT).code(), Some(125), "{:?}", user.text());
        said(&user)
    }
}

/// What Moat has said, with long lines in one piece again.
fn said(user: &Terminal) -> String {
    user.text().replace("\r\n    ", " ")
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

/// The same questions, one line each.
#[test]
fn a_terminal_that_can_only_print_gets_plain_lines() {
    let cloned = Cloned::new("dumb");
    cloned.policy(OPEN);
    let moat = || {
        let mut command = cloned.moat(&[]);
        command.env("TERM", "dumb");
        command
    };
    for no in ["\r", "yw\r", "\u{4}"] {
        let said = Cloned::answered(moat(), &[(QUESTION, no)]);
        assert!(said.contains(STOPPED) && !said.contains(WENT_ON), "{no:?}: {said}");
        let question = "moat: Use it? y yes, w go on without the file, Enter stop";
        assert!(said.contains(question) && !said.contains('\u{1b}'), "{said:?}");
    }
    let said = Cloned::answered(moat(), &[(QUESTION, "y\r")]);
    assert!(said.contains(WENT_ON), "{said}");
}

#[test]
fn a_key_selects_and_enter_confirms() {
    let cloned = Cloned::new("menu");
    cloned.policy(OPEN);
    let ends_with = |keys: &[&str]| {
        let mut user = Terminal::new(24, 80, cloned.moat(&[])).beside_sessions();
        user.wait_for("Enter confirms");
        for key in keys {
            user.type_in(key.as_bytes());
            // A person is not faster, and what comes at once was pasted.
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(user.finish(LIMIT).code(), Some(125), "{:?}", user.text());
        said(&user)
    };
    for no in [
        ["y", "\x1b"].as_slice(),
        &["y", "x", "\r"],
        &["ls -y\r", "\r"],
        &["\x1b[A", "\x1b[B", "\r"],
    ] {
        let said = ends_with(no);
        assert!(said.contains(STOPPED), "{no:?}: {said}");
    }
    // Up once is the way without the file, which agrees to nothing. So the next one asks again.
    let said = ends_with(&["\x1b[A", "\r"]);
    assert!(said.contains(WENT_ON), "{said}");
    let said = ends_with(&["w", "i", "t", "h", "o", "u", "t", "\r"]);
    assert!(said.contains(WENT_ON), "{said}");
    let said = ends_with(&["\x1b[A\x1b[A", "\r"]);
    assert!(said.contains(WENT_ON), "{said}");
    assert!(!cloned.at_a_terminal(None).contains(QUESTION));
}

/// Ctrl-C ends `moat` as it does without a menu, and the terminal is as it was.
#[test]
fn ctrl_c_ends_the_question() {
    let cloned = Cloned::new("interrupt");
    cloned.policy(OPEN);
    let mut user = Terminal::new(24, 80, cloned.moat(&[])).beside_sessions();
    let before = tcgetattr(&user.screen).expect("the modes").local_modes;
    user.wait_for("Enter confirms");
    user.type_in(b"y");
    user.type_in(b"\x03");
    let ended = user.finish(LIMIT);
    // In a job that ignores the signal it still stops.
    let stopped = ended.signal() == Some(2) || ended.code() == Some(125) && said(&user).contains(STOPPED);
    assert!(stopped, "{ended}: {:?}", user.text());
    assert!(!said(&user).contains(WENT_ON), "{:?}", user.text());
    assert_eq!(tcgetattr(&user.screen).expect("the modes").local_modes, before);
}

/// The shell that has started `moat` goes on with this terminal.
#[test]
fn a_signal_gives_the_terminal_back() {
    let cloned = Cloned::new("signal");
    cloned.policy(OPEN);
    for signal in [Signal::TERM, Signal::INT] {
        let mut user = Terminal::new(24, 80, cloned.moat(&[])).beside_sessions();
        let before = tcgetattr(&user.screen).expect("the modes").local_modes;
        user.wait_for("Enter confirms");
        assert_ne!(tcgetattr(&user.screen).expect("the modes").local_modes, before);
        user.signal(signal);
        let ended = user.finish(LIMIT);
        assert_eq!(ended.signal(), Some(signal.as_raw()), "{ended}: {:?}", user.text());
        assert_eq!(tcgetattr(&user.screen).expect("the modes").local_modes, before);
    }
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

#[test]
fn only_the_user_says_that_a_sign_in_is_kept() {
    const KEEP: &str = "Keep the sign-in";
    let cloned = Cloned::new("sign-in");
    let run = ["run", "claude", "--subscription"];
    let codex = ["run", "codex", "--subscription"];
    let kept = || {
        let output = cloned.command(&["sign-ins"]).output().expect("moat");
        assert!(output.status.success(), "{output:?}");
        let lines = String::from_utf8(output.stdout).expect("UTF-8");
        lines.lines().skip(1).map(str::to_owned).collect::<Vec<_>>()
    };
    let in_a_script = |args: &[&str]| {
        let output = cloned.command(args).stdin(Stdio::null()).output().expect("moat");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };

    // Whoever wants a subscription, nobody is asked in a script, and that is no yes.
    let said = in_a_script(&run);
    assert!(said.contains(WENT_ON) && !said.contains(KEEP), "{said}");
    for no in ["\r", "n\r", "\u{4}"] {
        let said = Cloned::answered(cloned.command(&run), &[(KEEP, no)]);
        assert!(said.contains(WENT_ON), "{no:?}: {said}");
    }
    assert_eq!(kept(), [""; 0]);

    // The yes to the file is none to this.
    cloned.policy("[network]\npresets = [\"anthropic:subscription\"]\n");
    let said = Cloned::answered(cloned.command(&["run", "claude"]), &[(QUESTION, "y\r"), (KEEP, "\r")]);
    assert!(said.contains(WENT_ON), "{said}");
    assert_eq!(kept(), [""; 0]);

    let said = Cloned::answered(cloned.command(&run), &[(KEEP, "y\r")]);
    assert!(said.contains(WENT_ON), "{said}");
    let lines = kept();
    assert!(lines.len() == 1 && lines[0].ends_with("  Anthropic"), "{lines:?}");
    // Asked once, and only for this provider.
    assert!(!Cloned::answered(cloned.command(&run), &[]).contains(KEEP));
    Cloned::answered(cloned.command(&codex), &[(KEEP, "\r")]);
    assert_eq!(kept(), lines);
    // With an API key nobody signs in.
    let mut with_a_key = cloned.command(&["run", "claude", "--policy", "anthropic"]);
    with_a_key.env("ANTHROPIC_API_KEY", "sk-ant-api03-none");
    assert!(!Cloned::answered(with_a_key, &[]).contains(KEEP));

    in_a_script(&["sign-ins", "forget"]);
    assert_eq!(kept(), [""; 0]);
    Cloned::answered(cloned.command(&run), &[(KEEP, "\r")]);
}

/// Somebody has put a directory into the repository that looks like the inside of another one, with a program in its
/// settings. Git takes it for a repository in there and below. Git before 2.38 does not know the setting against that,
/// and is played here by one that does not get it.
#[test]
fn a_repository_in_the_repository_runs_nothing() {
    for (name, is_old) in [("embedded", false), ("embedded-old", true)] {
        let cloned = Cloned::new(name);
        let sh = |script: &str| {
            let mut sh = Command::new("sh");
            let status = sh.args(["-ec", script]).current_dir(&cloned.0).status();
            assert!(status.expect("sh").success(), "{script}");
        };
        sh(r#"
            pwned=$PWD/pwned; cd repository; echo x >x; git add x
            git -c user.name=J -c user.email=j@example.com commit -qm x
            git clone -q --bare . evil; mkdir -p evil/refs/heads evil/objects/info evil/src evil/up
            git -C evil config core.bare false; git -C evil config core.worktree .
            printf '#!/bin/sh\ntouch "%s"\n' "$pwned" >evil/run; chmod +x evil/run
            git -C evil config core.fsmonitor "$PWD/evil/run"
            cp -R evil/HEAD evil/config evil/objects evil/refs evil/packed-refs evil/up/
            git -C evil/up config core.worktree ../.."#);
        let path = std::env::var("PATH").expect("PATH");
        let path = if is_old {
            sh(r#"
                mkdir bin; printf '#!/bin/bash\nargs=()\nfor arg; do [ "$arg" = safe.bareRepository=explicit ] && arg=moat.x=y; \
                    args+=("$arg"); done\nexec "%s" "${args[@]}"\n' "$(command -v git)" >bin/git; chmod +x bin/git"#);
            format!("{}:{path}", cloned.0.join("bin").display())
        } else {
            path
        };
        let pwned = cloned.0.join("pwned");
        for (dir, starts) in [
            ("repository", true),
            ("repository/evil", false),
            ("repository/evil/src", false),
            ("repository/evil/refs/heads", false),
            // This one says that its files are those of the real repository.
            ("repository/evil/up", is_old),
        ] {
            let mut moat = cloned.moat(&[]);
            let output = moat
                .current_dir(cloned.0.join(dir))
                .env("PATH", &path)
                .output()
                .expect("moat");
            let said = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(125), "{dir}: {said}");
            assert_eq!(said.contains(WENT_ON), starts, "{dir}: {said}");
            assert!(!pwned.exists(), "{dir}: the program has run: {said}");
        }
        // The trap works: this is what Git does by itself.
        sh("git -C repository/evil -c safe.bareRepository=all status >/dev/null || true");
        assert!(pwned.exists(), "Git has not run the program");
    }
}
