//! What the tests of whole sessions share.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::{self, File};
#[cfg(target_os = "linux")]
use std::io::ErrorKind;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use moatvm_session::Machine;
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
        #[cfg(target_os = "linux")]
        service: moatvm_vmd::SOCKET.into(),
        #[cfg(target_os = "macos")]
        program: from_env("MOAT"),
    }
}

/// The user and the group that `moat` belongs to, if this process is root on their behalf. The red team is, for its
/// networks; `moat` never is.
pub fn behind_sudo() -> Option<(u32, u32)> {
    let id = |name| std::env::var(name).ok()?.parse().ok();
    let user = id("SUDO_UID").zip(id("SUDO_GID"));
    user.filter(|_| rustix::process::geteuid().is_root())
}

/// A program that runs as the user, with a fresh environment.
pub fn command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command.env_clear().env("PATH", "/usr/local/bin:/usr/bin:/bin");
    for name in ["HOME", "MOAT_STATE_DIR"] {
        command.env(name, from_env(name));
    }
    if let Some((uid, gid)) = behind_sudo() {
        command.uid(uid).gid(gid);
    }
    command
}

/// A repository of the user who called `make`, with one commit.
pub struct Project(pub PathBuf);

impl Project {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("moat-session-{name}-{}", std::process::id()));
        let made = command("mkdir").args(["-m", "700"]).arg(&dir).status().expect("mkdir");
        assert!(made.success(), "a directory for the repository");
        let project = Self(dir);
        project.sh(
            r#"git init -q -b main; git config user.name Jane; git config user.email jane@example.com
            echo hello >README; git add .; git commit -qm start"#,
        );
        project
    }

    /// Runs a shell script as the user.
    pub fn sh(&self, script: &str) -> String {
        let mut sh = command("sh");
        let output = sh.args(["-ec", script]).current_dir(&self.0).output().expect("sh");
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
    // If the session was killed, nobody has waited for this.
    let until = Instant::now() + Duration::from_secs(10);
    while !vms().is_empty() {
        assert!(Instant::now() < until, "{:?} are left", vms());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// What VMs have on this machine: on macOS their directories.
#[cfg(target_os = "macos")]
pub fn vms() -> Vec<PathBuf> {
    fs::read_dir(machine().state.join("vms"))
        .expect("VMs")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.is_dir())
        .collect()
}

/// The VMs of this machine, by their network namespaces and cgroups.
#[cfg(target_os = "linux")]
pub fn vms() -> Vec<PathBuf> {
    ["/run/netns", "/sys/fs/cgroup/moat"]
        .iter()
        .flat_map(|dir| fs::read_dir(dir).into_iter().flatten())
        .map(|entry| entry.expect("entry").path())
        .filter(|path| {
            let name = path.file_name().and_then(OsStr::to_str);
            let number = name.and_then(|name| name.strip_prefix("moat-"));
            number.is_some_and(|number| number.parse::<u32>().is_ok())
        })
        .collect()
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
    processes(b"session-process")
}

/// The processes of `moat` with this command.
#[cfg(target_os = "linux")]
fn processes(command: &[u8]) -> Vec<Pid> {
    let is_one = |dir: &Path| {
        let arguments = fs::read(dir.join("cmdline")).unwrap_or_default();
        let mut arguments = arguments.split(|&b| b == 0);
        arguments.next().is_some_and(|program| program.ends_with(b"/moat")) && arguments.next() == Some(command)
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
    #[cfg(target_os = "macos")]
    for pid in &processes {
        // With the environment, which shows that there is something to see.
        let text = ps(&["-Ewwo", "command=", "-p", &pid.as_raw_nonzero().to_string()]);
        assert!(text.contains("session-process") && text.contains("HOME="), "{text}");
        assert!(
            !has_key(text.as_bytes()),
            "the key is in the arguments or the environment"
        );
    }
    #[cfg(target_os = "linux")]
    assert_hidden_in_proc(&processes, has_key);
    for entry in fs::read_dir(machine().state.join("sessions")).expect("sessions") {
        let path = entry.expect("entry").path();
        assert!(!has_key(&fs::read(&path).expect("read")), "{}", path.display());
    }
    processes.len()
}

#[cfg(target_os = "linux")]
fn assert_hidden_in_proc(sessions: &[Pid], has_key: impl Fn(&[u8]) -> bool) {
    let root = rustix::process::geteuid().is_root();
    // The one in the terminal has the key from its environment, where at least no other program of the user finds it.
    if !root {
        for pid in processes(b"run") {
            let environment = fs::read(format!("/proc/{pid}/environ"));
            assert!(environment.is_err_and(|e| e.kind() == ErrorKind::PermissionDenied));
        }
    }
    for pid in sessions {
        let dir = Path::new("/proc").join(pid.as_raw_nonzero().to_string());
        let arguments = fs::read(dir.join("cmdline")).expect("cmdline");
        assert!(!has_key(&arguments), "the key is among the arguments");
        // Not even the user gets to see these. Root does.
        match fs::read(dir.join("environ")) {
            Ok(environment) => assert!(root && !has_key(&environment), "the key is in the environment"),
            Err(e) => assert_eq!((root, e.kind()), (false, ErrorKind::PermissionDenied)),
        }
        assert_eq!(File::open(dir.join("mem")).is_ok(), root, "the memory");
    }
}

/// Has Moat download and convert its image, which can take longer than a test waits for something on a terminal.
#[allow(dead_code, reason = "not every suite uses that image")]
pub fn get_image(project: &Project) {
    let mut moat = command(from_env("MOAT"));
    moat.args(["run", "shell", "--", "-c", "true"]).current_dir(&project.0);
    let output = moat.stdin(Stdio::null()).output().expect("moat");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

/// Runs `moat` for a session that is there already.
pub fn moat(args: &[&str]) -> Output {
    command(from_env("MOAT")).args(args).output().expect("moat")
}

/// A terminal with a person at it.
pub struct Terminal {
    pub screen: File,
    program: Child,
    /// Everything it was ever sent.
    pub seen: Vec<u8>,
    /// Whether a test that fails ends all sessions of the user.
    ends_sessions: bool,
    /// How long it takes to answer a question, as on a slow connection. Then an answer that ends in `y` also comes in two
    /// pieces, of which the second is that letter.
    lag: Option<Duration>,
    /// Up to where questions were looked for in `seen`.
    looked: usize,
    replies: VecDeque<(Instant, Vec<u8>)>,
}

/// The answers of a terminal to the questions in `output`, and how much of it is done with. It knows where the cursor is
/// only if that was said just before.
fn replies(output: &[u8]) -> (Vec<Vec<u8>>, usize) {
    let (mut replies, mut place, mut at) = (Vec::new(), "1;1", 0);
    while let Some(start) = output[at..].windows(2).position(|two| two == b"\x1b[") {
        let start = at + start;
        let sequence = &output[start + 2..];
        let Some(end) = sequence.iter().position(|byte| (0x40..=0x7e).contains(byte)) else {
            return (replies, start);
        };
        let parameters = std::str::from_utf8(&sequence[..end]).unwrap_or_default();
        let reply = match sequence[end] {
            b'n' if parameters == "6" => format!("\x1b[{place}R"),
            b'n' if parameters == "5" => "\x1b[0n".to_owned(),
            b'c' if parameters.is_empty() => "\x1b[?62;22c".to_owned(),
            b'c' if parameters == ">" => "\x1b[>1;10;0c".to_owned(),
            b'q' if parameters == ">0" => "\x1bP>|terminal(1)\x1b\\".to_owned(),
            b'p' if parameters.ends_with('$') => format!("\x1b[{};2$y", parameters.trim_end_matches('$')),
            _ => String::new(),
        };
        if sequence[end] == b'H' {
            place = if parameters.is_empty() { "1;1" } else { parameters };
        }
        if !reply.is_empty() {
            replies.push(reply.into_bytes());
        }
        at = start + 2 + end + 1;
    }
    (replies, at.max(output.len().saturating_sub(1)))
}

impl Drop for Terminal {
    /// A test that fails leaves no session behind that the next one would find. The VM ends without its process, and
    /// the next session removes the files.
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.program.kill();
            let _ = self.program.wait();
            if !self.ends_sessions {
                return;
            }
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
            ends_sessions: true,
            lag: None,
            looked: 0,
            replies: VecDeque::new(),
        }
    }

    /// For tests that people run while they have sessions of their own.
    #[allow(dead_code, reason = "only the tests without a VM use it")]
    pub fn beside_sessions(mut self) -> Self {
        self.ends_sessions = false;
        self
    }

    #[allow(dead_code, reason = "only one test needs it")]
    pub fn slow(mut self, lag: Duration) -> Self {
        self.lag = Some(lag);
        self
    }

    /// Looks for as long as that, whatever comes.
    #[allow(dead_code, reason = "not every suite has a question of Moat's")]
    pub fn look(&mut self, time: Duration) {
        let until = Instant::now() + time;
        while Instant::now() < until {
            self.read();
        }
    }

    #[allow(dead_code, reason = "not every test sends signals")]
    pub fn signal(&self, signal: Signal) {
        kill_process(Pid::from_child(&self.program), signal).expect("kill");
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

    /// Reads what is there, or comes within a moment. Returns whether that was anything. Like every terminal, this one
    /// answers questions. The program may have ended meanwhile.
    fn read(&mut self) -> bool {
        while let Some((_, reply)) = self.replies.pop_front_if(|(due, _)| *due <= Instant::now()) {
            let _ = match reply.split_last() {
                // The pieces are read one by one, and nothing that the user types can come in between.
                Some((b'y', start)) => {
                    let sent = self.screen.write_all(start);
                    std::thread::sleep(Duration::from_millis(10));
                    let sent = sent.and_then(|()| self.screen.write_all(b"y"));
                    std::thread::sleep(Duration::from_millis(10));
                    sent
                }
                _ => self.screen.write_all(&reply),
            };
        }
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
        let (replies, done) = replies(&self.seen[self.looked..]);
        self.looked += done;
        for reply in replies {
            match self.lag {
                Some(lag) => self.replies.push_back((Instant::now() + lag, reply)),
                None => drop(self.screen.write_all(&reply)),
            }
        }
        true
    }
}
