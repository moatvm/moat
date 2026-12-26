//! What the tests of whole sessions share.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output};
use std::time::{Duration, Instant};

use moatvm_session::{Machine, User};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, Signal, kill_process};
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
        program: from_env("MOAT"),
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
    let vms = if cfg!(target_os = "macos") {
        "vms"
    } else {
        "vms/jail/firecracker"
    };
    let left = fs::read_dir(state.join(vms)).expect("VMs");
    let left: Vec<_> = left
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| name != ".lock")
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// The processes of sessions that were started at a terminal. They are not children of the test, and go on without it.
#[cfg(target_os = "macos")]
fn session_processes() -> Vec<Pid> {
    let moat = fs::canonicalize(from_env("MOAT")).expect("moat");
    let is_one = |command: &str| {
        let program = command.strip_suffix(" session-process").map(Path::new);
        program
            .and_then(|program| fs::canonicalize(program).ok())
            .is_some_and(|program| program == moat)
    };
    ps(&["-axo", "pid=,args="])
        .lines()
        .filter_map(|line| line.trim_start().split_once(' '))
        .filter(|(_, command)| is_one(command.trim()))
        .filter_map(|(pid, _)| Pid::from_raw(pid.parse().ok()?))
        .collect()
}

#[cfg(target_os = "macos")]
fn ps(args: &[&str]) -> String {
    let output = Command::new("/bin/ps").args(args).output().expect("ps");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The processes of sessions that were started at a terminal. They are not children of the test, and go on without it.
#[cfg(target_os = "linux")]
fn session_processes() -> Vec<Pid> {
    let moat = fs::canonicalize(from_env("MOAT")).expect("moat");
    let is_one = |dir: &Path| {
        let arguments = fs::read(dir.join("cmdline")).unwrap_or_default();
        fs::read_link(dir.join("exe")).is_ok_and(|exe| exe == moat)
            && arguments.split(|&b| b == 0).nth(1) == Some(b"session-process")
    };
    fs::read_dir("/proc")
        .expect("/proc")
        .filter_map(|entry| {
            let entry = entry.expect("entry");
            let pid = Pid::from_raw(entry.file_name().to_str()?.parse().ok()?)?;
            is_one(&entry.path()).then_some(pid)
        })
        .collect()
}

/// The key is nowhere where other programs could see it: not among the arguments or in the environment of a session
/// process, and not in what sessions have written. Returns how many session processes there are.
pub fn assert_hidden(key: &str) -> usize {
    let has_key = |bytes: &[u8]| String::from_utf8_lossy(bytes).contains(key);
    let processes = session_processes();
    for pid in &processes {
        let pid = pid.as_raw_nonzero().to_string();
        #[cfg(target_os = "macos")]
        {
            // With the environment, which shows that there is something to see.
            let text = ps(&["-Ewwo", "command=", "-p", &pid]);
            assert!(text.contains("session-process") && text.contains("HOME="), "{text}");
            assert!(
                !has_key(text.as_bytes()),
                "the key is in the arguments or the environment"
            );
        }
        #[cfg(target_os = "linux")]
        for file in ["cmdline", "environ"] {
            let bytes = fs::read(Path::new("/proc").join(&pid).join(file)).expect(file);
            assert!(!has_key(&bytes), "the key is in {file}");
        }
    }
    for entry in fs::read_dir(machine().state.join("sessions")).expect("sessions") {
        let path = entry.expect("entry").path();
        assert!(!has_key(&fs::read(&path).expect("read")), "{}", path.display());
    }
    processes.len()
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

impl Drop for Terminal {
    /// A test that fails leaves no session behind that the next one would find. The VM ends without its process, and
    /// the next session removes the files.
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.program.kill();
            let _ = self.program.wait();
            for pid in session_processes() {
                let _ = kill_process(pid, Signal::KILL);
            }
        }
    }
}

impl Terminal {
    pub fn new(rows: u16, cols: u16, mut command: Command) -> Self {
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
        // macOS has no flag for this. If the program got this end as well, it would not notice that the terminal closes.
        #[cfg(target_os = "linux")]
        let flags = flags | OpenptFlags::CLOEXEC;
        let screen = openpt(flags).expect("openpt");
        rustix::io::fcntl_setfd(&screen, rustix::io::FdFlags::CLOEXEC).expect("close it for others");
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
        // macOS takes a size only once the other end is open.
        let first = end();
        tcsetwinsize(&first, size).expect("size");
        let program = command.stdin(first).stdout(end()).stderr(end()).spawn().expect("start");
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
