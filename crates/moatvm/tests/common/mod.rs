//! What the tests of whole sessions share.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Output};
use std::time::{Duration, Instant};

use moatvm_session::{Machine, User};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{Winsize, tcsetwinsize};

/// `make test-session` and `make test-red-team` say in the environment where the parts are.
pub fn from_env(name: &str) -> PathBuf {
    std::env::var_os(name)
        .unwrap_or_else(|| panic!("{name} is set by make test-session and make test-red-team"))
        .into()
}

pub fn machine() -> Machine {
    Machine {
        state: from_env("MOAT_STATE_DIR"),
        parts: from_env("MOAT_LIB_DIR"),
    }
}

/// A repository of the user who called `make`, with one commit.
pub struct Project(pub PathBuf);

impl Project {
    pub fn new(name: &str) -> Self {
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
    pub fn sh(&self, script: &str) -> String {
        let mut command = User::current().expect("user").command("sh");
        let output = command.args(["-ec", script]).current_dir(&self.0).output().expect("sh");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{script}: {stderr}");
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Nothing of any session is left, except for logs.
pub fn assert_clean() {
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

/// Runs `moat` as the user, without root.
pub fn moat(args: &[&str]) -> Output {
    let mut command = User::current().expect("user").command(from_env("MOAT"));
    let command = command.args(args).env("MOAT_STATE_DIR", from_env("MOAT_STATE_DIR"));
    command.output().expect("moat")
}

/// A terminal with a person at it.
pub struct Terminal {
    pub screen: File,
    program: Child,
    /// Everything it was ever sent.
    pub seen: Vec<u8>,
}

impl Terminal {
    pub fn new(rows: u16, cols: u16, mut command: Command) -> Self {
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
            seen: Vec::new(),
        }
    }

    pub fn type_in(&mut self, keys: &[u8]) {
        self.screen.write_all(keys).expect("type");
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    pub fn wait_for(&mut self, text: &str) {
        let until = Instant::now() + Duration::from_secs(90);
        while !self.text().contains(text) {
            assert!(Instant::now() < until, "waiting for {text:?}: {:?}", self.text());
            self.read();
        }
    }

    /// Waits until the program has ended, and reads the rest.
    pub fn finish(&mut self, limit: Duration) -> ExitStatus {
        let start = Instant::now();
        loop {
            let status = self.program.try_wait().expect("wait");
            while self.read() {}
            if let Some(status) = status {
                return status;
            }
            if start.elapsed() > limit {
                let _ = self.program.kill();
                let _ = self.program.wait();
                panic!("moat still runs after {limit:?}: {:?}", self.text());
            }
        }
    }

    /// Reads what is there, or comes within a moment. Returns whether that was anything.
    fn read(&mut self) -> bool {
        let pause = Timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        };
        if poll(&mut [PollFd::new(&self.screen.as_fd(), PollFlags::IN)], Some(&pause)).expect("poll") == 0 {
            return false;
        }
        let mut buf = [0; 4096];
        // It fails when nobody has the other end any more.
        let Ok(n @ 1..) = self.screen.read(&mut buf) else {
            std::thread::sleep(Duration::from_millis(10));
            return false;
        };
        self.seen.extend_from_slice(&buf[..n]);
        true
    }
}
