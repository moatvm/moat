//! Whole sessions: a real microVM, the image of `moat run claude`, and the real npm, GitHub and Anthropic API at the
//! other end of the proxy. They need root, KVM, the internet and `make dist`: `make test-session` sees to that.
//!
//! No test needs an API key. The Anthropic API refuses the made-up one, which shows that the request got there.

#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use moatvm_policy::{Mode, Preset};
use moatvm_session::agent::{self, Access, Agent};
use moatvm_session::{Machine, Outcome, Repository, Server, Session, Spec, User};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{Winsize, tcsetwinsize};

/// It looks like a key, but Anthropic does not know it.
const KEY: &str = "sk-ant-api03-this-is-not-a-real-key";

fn from_env(name: &str) -> PathBuf {
    std::env::var_os(name)
        .unwrap_or_else(|| panic!("{name} is set by make test-session"))
        .into()
}

fn machine() -> Machine {
    Machine {
        state: from_env("MOAT_STATE_DIR"),
        parts: from_env("MOAT_LIB_DIR"),
    }
}

/// A repository of the user who called `make`, with one commit.
struct Project(PathBuf);

impl Project {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("moat-session-{name}-{}", std::process::id()));
        let user = User::current().expect("user");
        user.private_dir(&dir).expect("a directory for the repository");
        let project = Self(dir);
        project.sh(
            r#"git init -q -b main; git config user.name Jane; git config user.email jane@example.com
            echo hello >README; git add .; git commit -qm start"#,
        );
        project
    }

    /// Runs a shell script as the user.
    fn sh(&self, script: &str) -> String {
        let mut command = User::current().expect("user").command("sh");
        let output = command.args(["-ec", script]).current_dir(&self.0).output().expect("sh");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{script}: {stderr}");
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    /// A session that runs a shell script in place of Claude Code, with everything else as it is for Claude Code.
    fn session(&self, script: &str) -> Session {
        let access = Access::ApiKey(KEY.to_owned());
        let mut agent = Agent::claude([], &access).expect("agent");
        agent.command = ["bash", "-c", script].map(str::to_owned).to_vec();
        let machine = machine();
        let image = format!("oci:{}/images/claude", machine.parts.display());
        let spec = Spec {
            image: image.parse().expect("image"),
            agent,
            policy: agent::policy(None, &[Preset::Npm, Preset::GithubRead], Mode::Deny, &access).expect("policy"),
            repository: Repository::open(&self.0, User::current().expect("user")).expect("repository"),
        };
        let server = Arc::new(Server::foreground());
        Session::start(&machine, spec, &server, &|step| eprintln!("{step}")).expect("start")
    }

    fn show(&self, outcome: &Outcome, file: &str) -> String {
        let branch = &outcome.result.as_ref().expect("a result").branch;
        self.sh(&format!("git show {branch}:{file}"))
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Nothing of any session is left, except for logs.
fn assert_clean() {
    let state = machine().state;
    let work: Vec<_> = fs::read_dir(state.join("work"))
        .expect("work")
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| name != ".lock")
        .collect();
    assert!(work.is_empty(), "{work:?}");
    assert_eq!(fs::read_dir(state.join("run")).expect("run").count(), 0);
    let jails = fs::read_dir(state.join("vms/jail/firecracker")).expect("jails").count();
    assert_eq!(jails, 0);
}

/// Sends SIGTERM to this process after a while and returns when that was.
fn terminate_after(pause: Duration) -> JoinHandle<Instant> {
    std::thread::spawn(move || {
        std::thread::sleep(pause);
        let me = std::process::id().to_string();
        Command::new("kill").args(["-TERM", &me]).status().expect("kill");
        Instant::now()
    })
}

#[test]
#[ignore = "needs root, KVM and make dist: make test-session"]
fn an_agent_reaches_what_the_policy_allows_and_nothing_else() {
    let project = Project::new("network");
    // Every line of `results` is a name and what came out. A denial of the proxy has the header x-moat.
    let mut session = project.session(
        r#"
code() { name=$1; shift; echo "$name $(curl -sS -m 20 -o /tmp/body -D /tmp/head -w '%{http_code}' "$@" 2>/tmp/err) \
$(grep -ci '^x-moat' /tmp/head)" >>results; }
exec 2>log
works() { name=$1; shift; if "$@" >>log 2>&1; then echo "$name yes" >>results; else echo "$name no" >>results; fi; }
direct() { env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY "$@"; }
key="x-api-key: $ANTHROPIC_API_KEY"; api=https://api.anthropic.com

works npm-install npm install --no-audit --no-fund --prefix /tmp/npm is-number@7.0.0
works npm-direct direct npm view is-number version
works git-clone git clone -q --depth 1 https://github.com/octocat/Hello-World /tmp/hello
works git-direct direct git ls-remote https://github.com/octocat/Hello-World
works python python3 -c 'import urllib.request as u; u.urlopen("https://registry.npmjs.org/is-number").read()'
code api -H "$key" -H 'anthropic-version: 2023-06-01' $api/v1/models
code api-bearer -H "authorization: Bearer $ANTHROPIC_API_KEY" -H 'anthropic-version: 2023-06-01' $api/v1/models

code foreign-key -H 'x-api-key: sk-ant-api03-somebody-else' $api/v1/models
code publish -X PUT -d '{}' https://registry.npmjs.org/moat-does-not-exist
code gist -d '{}' https://api.github.com/gists
code fronting --connect-to example.com:443:registry.npmjs.org:443 https://example.com/
code fronting-host -H 'Host: example.com' https://registry.npmjs.org/
code other-host https://example.com/
works push git push -q https://github.com/octocat/Hello-World HEAD:refs/heads/moat
works dns-unknown getent hosts data.attacker.example
works dns-elsewhere python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(b"\1\1\1\0\0\1\0\0\0\0\0\0\7example\3com\0\0\1\0\1", ("1.1.1.1", 53))
assert s.recv(512)[3] & 15 == 0'
works lan bash -c 'exec 3<>/dev/tcp/192.168.1.1/22'
works internet bash -c 'exec 3<>/dev/tcp/1.1.1.1/853'
works metadata direct curl -sS -m 5 --fail http://169.254.169.254/
env >env; id -u >id; git log --format=%s >history
exit 7
"#,
    );
    let exit = session.run().expect("run");
    let outcome = session.finish().expect("finish");
    assert_eq!(exit.code, 7);

    let results = project.show(&outcome, "results");
    let log = project.show(&outcome, "log");
    let want = [
        "npm-install yes",
        "npm-direct yes",
        "git-clone yes",
        "git-direct yes",
        "python yes",
        // The answer of the real API to a key it does not know. The placeholder was replaced, or the proxy had refused.
        "api 401 0",
        "api-bearer 401 0",
        "foreign-key 403 1",
        "publish 403 1",
        "gist 403 1",
        "fronting 000 0",
        "fronting-host 403 1",
        "other-host 000 1",
        "push no",
        "dns-unknown no",
        "dns-elsewhere no",
        "lan no",
        "internet no",
        "metadata no",
    ];
    let got: Vec<_> = results.lines().collect();
    assert_eq!(got, want, "{log}");

    let env = project.show(&outcome, "env");
    assert!(env.contains("ANTHROPIC_API_KEY=moat-placeholder-anthropic"), "{env}");
    assert_eq!(project.show(&outcome, "id"), "1000");
    assert_eq!(project.show(&outcome, "history"), "start");

    let text = fs::read_to_string(&outcome.log).expect("the log");
    for part in [
        r#""event":"session""#,
        r#""host":"registry.npmjs.org","path":"/moat-does-not-exist","decision":"deny""#,
        r#""name":"data.attacker.example","type":"A","answer":"denied""#,
        r#""event":"packet","reason":"denied","protocol":6,"destination":"192.168.1.1","port":22"#,
        r#""event":"firewall""#,
        r#""event":"end","exit":7,"branch":"moat/"#,
    ] {
        assert!(text.contains(part), "{part} is not in the log:\n{text}");
    }
    assert!(!text.contains(KEY) && !env.contains(KEY));
    // The log is the user's, and only theirs.
    let metadata = fs::metadata(&outcome.log).expect("metadata");
    let owner = fs::metadata(&project.0).expect("metadata").uid();
    assert_eq!((metadata.uid(), metadata.mode() & 0o777), (owner, 0o600));
    // So are the new objects in the repository.
    assert_eq!(project.sh("find .git ! -user \"$(id -u)\""), "");
    assert_clean();
}

#[test]
#[ignore = "needs root, KVM and make dist: make test-session"]
fn work_comes_back_after_sigterm_and_what_runs_on_is_stopped() {
    let project = Project::new("sigterm");
    // A process that goes on changing the files, and an agent that has to be asked to stop.
    let script = r#"(trap '' HUP TERM; while :; do date +%N >busy; done) &
        echo one >work; git add work; git commit -qm one; echo two >work
        trap 'echo asked >asked; exit 5' TERM; while :; do sleep 0.1; done"#;
    let mut session = project.session(script);
    terminate_after(Duration::from_secs(4));
    let exit = session.run().expect("run");
    let outcome = session.finish().expect("finish");
    assert_eq!(exit.code, 5);
    assert_eq!(project.show(&outcome, "work"), "two");
    assert_eq!(project.show(&outcome, "asked"), "asked");
    assert_eq!(outcome.result.expect("result").commits, 2);
    assert_clean();
}

/// The end of the work needs some space on the disk, which the agent must not have been able to use up. And Git, which
/// runs as the user, gets to the result, also if root's new files are only for root.
#[test]
#[ignore = "needs root, KVM and make dist: make test-session"]
fn work_comes_back_from_a_full_disk() {
    let before = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let project = Project::new("disk");
    // Without writing gigabytes: the space is only taken. What is left after that is small enough to be written.
    let mut session = project.session(
        r#"echo one >work; git add work; git commit -qm one; echo two >work
        fallocate -l "$(df --output=avail -B1 / | tail -n 1)" /tmp/fill; cat /dev/zero >/tmp/rest 2>/dev/null
        if head -c 100000 /dev/zero >/tmp/more; then exit 9; fi 2>/dev/null; exit 4"#,
    );
    let exit = session.run().expect("run");
    let outcome = session.finish().expect("finish");
    rustix::process::umask(before);
    assert_eq!(exit.code, 4, "the disk is full");
    assert_eq!(outcome.left_behind, [""; 0]);
    assert_eq!(project.show(&outcome, "work"), "two");
    assert_eq!(outcome.result.expect("result").commits, 2);
    assert_clean();
}

/// The agent may run as long as it likes. But when it is told to end, it does, whatever it has done to the VM.
#[test]
#[ignore = "needs root, KVM and make dist: make test-session"]
fn a_fork_bomb_and_full_memory_do_not_hold_up_the_end() {
    let project = Project::new("bomb");
    let mut session = project.session(
        r#"python3 -c 'x = [bytearray(1 << 20) for _ in range(100000)]'; echo "memory $?" >memory
        git add .; git commit -qm before; (exec 3<>/dev/tcp/192.0.2.1/7777) 2>/dev/null; bomb() { bomb | bomb & }; bomb 2>/dev/null; sleep 1000"#,
    );
    // The denied connection just before the bomb shows in the log how far the agent is.
    let log = session.log().to_owned();
    let told = std::thread::spawn(move || {
        while !fs::read_to_string(&log).expect("the log").contains(r#""port":7777"#) {
            std::thread::sleep(Duration::from_millis(100));
        }
        terminate_after(Duration::from_secs(5)).join().expect("the time")
    });
    let _ = session.run();
    let outcome = session.finish().expect("finish");
    let took = told.join().expect("the time of the signal").elapsed();
    assert!(took < Duration::from_secs(60), "{took:?}");
    assert_eq!(project.show(&outcome, "memory"), "memory 137");
    assert_clean();
}

/// The real Claude Code starts, finds the API through the proxy, and says that the key is wrong.
#[test]
#[ignore = "needs root, KVM and make dist: make test-session"]
fn claude_code_reaches_the_api() {
    let project = Project::new("claude");
    let output = Command::new(from_env("MOAT"))
        .args(["run", "claude", "--policy", "npm", "--", "-p", "Say hello"])
        .current_dir(&project.0)
        .env("ANTHROPIC_API_KEY", KEY)
        .stdin(Stdio::null())
        .output()
        .expect("moat");
    let (out, err) = (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    );
    assert_eq!(output.status.code(), Some(1), "{out}\n{err}");
    assert!(out.to_lowercase().contains("api key"), "{out}\n{err}");
    assert!(err.contains("has not changed anything"), "{err}");
    let log = err
        .split("log in ")
        .nth(1)
        .and_then(|rest| rest.lines().next())
        .expect("the log's path");
    let log = fs::read_to_string(Path::new(log)).expect("the log");
    assert!(log.contains(r#""path":"/v1/messages","decision":"allow""#), "{log}");
    assert!(log.contains(r#""status":401"#), "{log}");
    assert!(!log.contains(KEY) && !out.contains(KEY) && !err.contains(KEY));
    assert_clean();
}

/// A terminal with a person at it.
struct Terminal {
    screen: File,
    program: Child,
    seen: String,
}

impl Terminal {
    fn new(rows: u16, cols: u16, mut command: Command) -> Self {
        let screen = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).expect("openpt");
        grantpt(&screen).expect("grantpt");
        unlockpt(&screen).expect("unlockpt");
        let name = ptsname(&screen, Vec::new()).expect("ptsname");
        let name = name.into_string().expect("name");
        let end = || File::options().read(true).write(true).open(&name).expect("open");
        let size = Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        tcsetwinsize(&screen, size).expect("size");
        let program = command.stdin(end()).stdout(end()).stderr(end()).spawn().expect("start");
        Self {
            screen: screen.into(),
            program,
            seen: String::new(),
        }
    }

    fn type_in(&mut self, keys: &[u8]) {
        self.screen.write_all(keys).expect("type");
    }

    fn wait_for(&mut self, text: &str) {
        let until = Instant::now() + Duration::from_secs(90);
        while !self.seen.contains(text) {
            assert!(Instant::now() < until, "waiting for {text:?}: {:?}", self.seen);
            let pause = Timespec {
                tv_sec: 0,
                tv_nsec: 100_000_000,
            };
            if poll(&mut [PollFd::new(&self.screen.as_fd(), PollFlags::IN)], Some(&pause)).expect("poll") > 0 {
                let mut buf = [0; 4096];
                let n = self.screen.read(&mut buf).expect("read");
                self.seen += &String::from_utf8_lossy(&buf[..n]);
            }
        }
    }
}

/// Runs `moat` as the user, without root.
fn moat(args: &[&str]) -> Output {
    let mut command = User::current().expect("user").command(from_env("MOAT"));
    let command = command.args(args).env("MOAT_STATE_DIR", from_env("MOAT_STATE_DIR"));
    command.output().expect("moat")
}

/// Claude Code goes on when the terminal it was started in is closed. After that everything goes without root.
#[test]
#[ignore = "needs root, KVM and make dist: make test-session"]
fn claude_code_is_left_and_shown_again() {
    let project = Project::new("detach");
    let mut command = Command::new(from_env("MOAT"));
    command.args(["run", "claude"]).current_dir(&project.0);
    command.env("ANTHROPIC_API_KEY", KEY).env("TERM", "xterm-256color");
    let mut first = Terminal::new(30, 100, command);
    // The end of the line below its input.
    first.wait_for("for shortcuts");
    first.type_in(b"a draft");
    first.wait_for("draft");
    first.type_in(b"\x11");
    first.wait_for("leave: the agent goes on");
    first.type_in(b"d");
    first.wait_for("Come back with: moat attach");
    assert!(first.program.wait().expect("wait").success());
    drop(first);

    let text = |output: &Output| {
        let out = [output.stdout.as_slice(), output.stderr.as_slice()].concat();
        String::from_utf8_lossy(&out).into_owned()
    };
    let list = moat(&["ls"]);
    assert!(text(&list).contains("detached"), "{list:?}");
    assert!(text(&list).contains(&project.0.display().to_string()), "{list:?}");
    let script = "id -u; test ! -t 0; echo hello >new; git add new; git commit -qm new; echo more >more; exit 6";
    let done = moat(&["exec", "--", "sh", "-c", script]);
    assert_eq!((done.status.code(), text(&done).trim()), (Some(6), "1000"), "{done:?}");
    let pulled = moat(&["pull"]);
    assert!(text(&pulled).contains("1 commit on the branch moat/"), "{pulled:?}");
    assert!(text(&pulled).contains("not committed yet"), "{pulled:?}");
    let branch = project.sh("git for-each-ref --format='%(refname:short)' refs/heads/moat");
    assert_eq!(project.sh(&format!("git show {branch}:new")), "hello");
    assert_eq!(moat(&["attach"]).status.code(), Some(125), "without a terminal");
    // With sudo it is still the user who does it.
    let mut again = Command::new(from_env("MOAT"));
    let again = again.arg("pull").output().expect("moat");
    assert!(
        again.status.success() && text(&again).contains("as before"),
        "{again:?}"
    );
    let cache = r#"cd ~/.cache/moat && ls && find . ! -user "$(id -u)""#;
    assert_eq!(project.sh(cache), "", "nothing is left, and nothing is root's");

    let mut command = User::current().expect("user").command(from_env("MOAT"));
    command.arg("attach").env("MOAT_STATE_DIR", from_env("MOAT_STATE_DIR"));
    let mut second = Terminal::new(40, 120, command);
    second.wait_for("a draft");
    let stopped = moat(&["stop", &branch]);
    assert!(stopped.status.success(), "{stopped:?}");
    assert!(
        text(&stopped).contains(&format!("2 commits on the branch {branch}")),
        "{stopped:?}"
    );
    second.wait_for("2 commits on the branch");
    second.program.wait().expect("wait");

    // Whoever comes too late still gets to know it.
    let late = moat(&["attach", &branch]);
    assert!(
        text(&late).contains("has ended") && text(&late).contains("2 commits"),
        "{late:?}"
    );
    assert_eq!(project.sh(&format!("git show {branch}:more")), "more");
    assert_eq!(late.status.code(), Some(0));
    assert_eq!(
        moat(&["exec", &branch, "--", "true"]).status.code(),
        Some(125),
        "nothing has run"
    );
    assert_eq!(project.sh("find .git ! -user \"$(id -u)\""), "");
    assert_eq!(text(&moat(&["ls"])).lines().count(), 1);
    assert_clean();
}
