//! The person at this machine, who owns the repository. Everything here runs as that user, also behind `sudo`.

#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::ffi::OsStr;
use std::fs::DirBuilder;
use std::io::{self, Read};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use moatvm_proto::printable;
use nix::unistd::Uid;
#[cfg(target_os = "linux")]
use nix::unistd::{Gid, initgroups, setgid, setgroups, setuid};
use rustix::process::{Pid, Signal, kill_process_group, test_kill_process_group};

use crate::Error;

/// The process groups of the programs that [`output`] runs, and whether [`stop_programs`] has ended that.
static RUNNING: Mutex<(Vec<Pid>, bool)> = Mutex::new((Vec::new(), false));
/// How long programs may take to clean up when they are stopped.
const STOPPING: Duration = Duration::from_secs(2);

/// How often to look how much memory a program takes, see [`output_within`].
const MEMORY_CHECK: Duration = Duration::from_millis(100);

/// How much of what a program writes is kept. Everything we ask Git for is short.
const MAX_OUTPUT: u64 = 1 << 20;

/// Who runs programs such as Git.
#[derive(Clone, Debug)]
pub struct User {
    home: PathBuf,
}

impl User {
    /// The user this process runs as. Behind `sudo` that is the one who called it: this gives up root for good, because
    /// nothing in this process needs it, and what it makes shall belong to the user.
    ///
    /// On macOS nothing needs root in the first place, so there it is an error.
    pub fn current() -> Result<Self, Error> {
        if cfg!(target_os = "macos") && Uid::effective().is_root() {
            return Err(Error::Invalid(
                "on macOS moat needs no root and must not have it: run it without sudo".to_owned(),
            ));
        }
        let id = |name| std::env::var(name).ok()?.parse::<u32>().ok();
        if let (Some(uid), Some(gid)) = (id("SUDO_UID"), id("SUDO_GID"))
            && uid != 0
            && Uid::effective().is_root()
        {
            become_user(uid, gid).map_err(|e| Error::io("go on without root", e.into()))?;
        }
        let entry =
            nix::unistd::User::from_uid(Uid::effective()).map_err(|e| Error::io("look up the user", e.into()))?;
        Ok(Self {
            home: entry.map_or_else(|| PathBuf::from("/"), |entry| entry.dir),
        })
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    #[cfg(test)]
    #[cfg(target_os = "linux")]
    pub(crate) fn with_home(self, home: &Path) -> Self {
        Self { home: home.to_owned() }
    }

    /// Where the state of all sessions of the user is.
    pub fn state(&self) -> Result<PathBuf, Error> {
        if let Some(dir) = dir_from_env("MOAT_STATE_DIR")? {
            return Ok(dir);
        }
        if cfg!(target_os = "macos") {
            return Ok(self.home().join("Library/Application Support/moat"));
        }
        // The specification says to ignore a relative one.
        let dir = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .unwrap_or_else(|| self.home().join(".local/state"));
        Ok(dir.join("moat"))
    }

    /// A program for the user. It gets a fresh environment: ours can hold credentials.
    pub fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
            )
            .env("HOME", &self.home)
            .env("LC_ALL", "C")
            .stdin(Stdio::null());
        command
    }
}

/// A directory from the environment. Programs that run in another directory get it as well.
pub fn dir_from_env(name: &str) -> Result<Option<PathBuf>, Error> {
    let dir = std::env::var_os(name).filter(|dir| !dir.is_empty()).map(PathBuf::from);
    dir.map(|dir| std::path::absolute(&dir))
        .transpose()
        .map_err(|e| Error::Invalid(format!("{name}: {e}")))
}

/// Keeps other programs of the user from reading the memory of this process, which can hold an API key, and that memory
/// from ending up in a core dump.
#[cfg(target_os = "linux")]
pub fn hide_memory() -> io::Result<()> {
    use rustix::process::{DumpableBehavior, set_dumpable_behavior};
    Ok(set_dumpable_behavior(DumpableBehavior::NotDumpable)?)
}

/// Keeps the memory of this process, which can hold an API key, from ending up in a core dump. macOS has nothing with
/// which a process hides its environment from other programs of the same user (`docs/threat-model.md`).
#[cfg(target_os = "macos")]
pub fn hide_memory() -> io::Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    Ok(setrlimit(Resource::Core, none)?)
}

/// There are no sessions on other systems so far.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn hide_memory() -> io::Result<()> {
    Ok(())
}

/// Makes a directory that only the user (and root) can look into, and those above it. Fails if it exists.
pub fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.mode(0o700);
    if let Some(parent) = path.parent() {
        builder.recursive(true).create(parent)?;
    }
    builder.recursive(false).create(path)
}

#[cfg(target_os = "linux")]
fn become_user(uid: u32, gid: u32) -> nix::Result<()> {
    let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
    let entry = nix::unistd::User::from_uid(uid)?;
    match entry.and_then(|entry| CString::new(entry.name).ok()) {
        Some(name) => initgroups(&name, gid)?,
        None => setgroups(&[])?,
    }
    setgid(gid)?;
    setuid(uid)
}

/// Nobody gets here on macOS, and there are no sessions on other systems.
#[cfg(not(target_os = "linux"))]
fn become_user(_: u32, _: u32) -> nix::Result<()> {
    Err(nix::errno::Errno::ENOTSUP)
}

/// Runs a program and returns what it printed. After `limit` it is killed, with everything it started.
///
/// Its error messages can quote what the guest wrote, so they are escaped.
pub fn output(command: &mut Command, limit: Duration) -> Result<String, String> {
    output_within(command, limit, None)
}

/// As [`output`]. On macOS the program is also killed when it and what it started take more than `memory` KiB.
///
/// That is what `ulimit -v` does on Linux, which macOS does not have. It is less strict: this looks every
/// [`MEMORY_CHECK`], and the program can take more in between.
pub fn output_within(command: &mut Command, limit: Duration, memory: Option<u64>) -> Result<String, String> {
    let memory = memory.filter(|_| cfg!(target_os = "macos"));
    command.stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    let mut running = running();
    let mut child = command
        .spawn()
        .map_err(|e| format!("{}: {e}", command.get_program().display()))?;
    running.0.extend(group(&child));
    drop(running);
    let (stdout, stderr) = (collect(child.stdout.take()), collect(child.stderr.take()));
    let status = wait(&mut child, limit, memory);
    let text = |thread: std::thread::JoinHandle<Vec<u8>>| {
        String::from_utf8_lossy(&thread.join().unwrap_or_default()).into_owned()
    };
    let (stdout, stderr) = (text(stdout), text(stderr));
    match status.map_err(|e| e.to_string())? {
        End::Itself(status) if status.success() => Ok(stdout),
        End::Itself(status) if stderr.trim().is_empty() => Err(status.to_string()),
        End::Itself(_) => Err(printable(stderr.trim())),
        End::Time => Err(format!("it took longer than {} seconds", limit.as_secs())),
        End::Memory => Err("it needs too much memory".to_owned()),
    }
}

/// Keeps the first [`MAX_OUTPUT`] bytes and reads the rest, so that the program does not wait.
fn collect(from: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        if let Some(mut from) = from {
            let _ = from.by_ref().take(MAX_OUTPUT).read_to_end(&mut kept);
            let _ = io::copy(&mut from, &mut io::sink());
        }
        kept
    })
}

/// Waits forever if [`stop_programs`] was called: this process is about to end, and nobody should act on a program that
/// was stopped half way.
fn running() -> MutexGuard<'static, (Vec<Pid>, bool)> {
    loop {
        let running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
        if !running.1 {
            return running;
        }
        drop(running);
        std::thread::sleep(STOPPING);
    }
}

fn group(child: &Child) -> Option<Pid> {
    Pid::from_raw(child.id().cast_signed())
}

/// Ends the programs that [`output`] runs, with everything they started, and lets no new ones start. This is for a
/// process that ends: whoever waits for [`output`] waits until then.
pub fn stop_programs() {
    let mut running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
    running.1 = true;
    let groups = std::mem::take(&mut running.0);
    drop(running);
    // Git removes most of its temporary files when it is asked to end.
    for signal in [Signal::TERM, Signal::KILL] {
        for &group in &groups {
            let _ = kill_process_group(group, signal);
        }
        let until = Instant::now() + STOPPING;
        while groups.iter().any(|&group| test_kill_process_group(group).is_ok()) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// How a program has ended.
enum End {
    Itself(std::process::ExitStatus),
    /// It was killed because it took too long.
    Time,
    /// It was killed because it took too much memory, or because nobody can say how much it takes.
    Memory,
}

fn wait(child: &mut Child, limit: Duration, memory: Option<u64>) -> io::Result<End> {
    let until = Instant::now() + limit;
    let group = group(child);
    let mut next_check = Instant::now();
    let end = loop {
        if let Some(status) = child.try_wait()? {
            break End::Itself(status);
        }
        if Instant::now() >= until {
            break End::Time;
        }
        if let (Some(memory), Some(group)) = (memory, group)
            && Instant::now() >= next_check
        {
            next_check = Instant::now() + MEMORY_CHECK;
            if memory_of(group).is_none_or(|taken| taken > memory) {
                // If it has just ended, there is nothing to look at.
                break child.try_wait()?.map_or(End::Memory, End::Itself);
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    if !matches!(end, End::Itself(_)) {
        if let Some(group) = group {
            let _ = kill_process_group(group, Signal::KILL);
        }
        child.wait()?;
    }
    running().0.retain(|&other| Some(other) != group);
    Ok(end)
}

/// The memory in KiB that the processes of a group take together. `None` if that cannot be found out.
fn memory_of(group: Pid) -> Option<u64> {
    let output = Command::new("/bin/ps")
        .args(["-o", "pid=", "-g", &group.as_raw_nonzero().to_string()])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    let mut sizes = text
        .split_whitespace()
        .map(|pid| footprint(pid.parse().ok()?))
        .peekable();
    sizes.peek()?;
    Some(sizes.sum::<Option<u64>>()? >> 10)
}

/// The memory in bytes that a process takes, also what macOS has compressed or moved to the disk. The resident size that
/// `ps` prints is without that: bytes that are all the same would hardly count once the memory gets short. A process that
/// has just ended takes nothing.
#[cfg(target_os = "macos")]
#[allow(
    unsafe_code,
    reason = "macOS tells this only through a call for which there is no safe binding"
)]
fn footprint(pid: i32) -> Option<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v4>::zeroed();
    // SAFETY: with this flavor the call writes at most one `rusage_info_v4` to the pointer, which has room for it, and
    // keeps nothing. The struct has only integers, so the zeros in it are a valid value if nothing was written.
    let (result, usage) = unsafe {
        let result = libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, usage.as_mut_ptr().cast());
        (result, usage.assume_init())
    };
    if result == 0 {
        return Some(usage.ri_phys_footprint);
    }
    (io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)).then_some(0)
}

/// Only macOS needs it, see [`output_within`].
#[cfg(not(target_os = "macos"))]
fn footprint(_: i32) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut command = User::current().expect("user").command("sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn output_or_reason() {
        let limit = Duration::from_secs(20);
        assert_eq!(output(&mut sh("echo hi"), limit), Ok("hi\n".to_owned()));
        assert_eq!(
            output(&mut sh(r"printf 'no \033[2J' >&2; exit 1"), limit),
            Err(r"no \u{1b}[2J".to_owned())
        );
        // More than is kept, on both streams: nobody waits for anybody.
        let much = "head -c 3000000 /dev/zero; head -c 3000000 /dev/zero >&2";
        assert_eq!(output(&mut sh(much), limit).map(|s| s.len() as u64), Ok(MAX_OUTPUT));
    }

    #[test]
    fn what_takes_too_long_is_killed_with_its_children() {
        let start = Instant::now();
        // The child holds the pipes open, so this returns early only if it is killed as well.
        let result = output(&mut sh("sleep 60 & wait"), Duration::from_millis(200));
        assert!(result.is_err_and(|e| e.contains("took longer")));
        assert!(start.elapsed() < Duration::from_secs(30));
    }

    /// The memory is taken by a child, as Git has them, and in one go.
    #[test]
    #[cfg(target_os = "macos")]
    fn what_takes_too_much_memory_is_killed_with_its_children() {
        let start = Instant::now();
        let limit = Duration::from_secs(20);
        let script = |mib: u32| format!("perl -e '$x = \"x\" x ({mib} << 20); sleep 1; print length $x' & wait; echo");
        let taken = |mib| output_within(&mut sh(&script(mib)), limit, Some(200 << 10));
        assert_eq!(taken(400), Err("it needs too much memory".to_owned()));
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
        assert_eq!(taken(20), Ok(format!("{}\n", 20 << 20)));
    }

    #[test]
    fn programs_do_not_get_our_environment() {
        // Cargo sets this for every test.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let env = output(&mut sh("env"), Duration::from_secs(20)).expect("env");
        assert!(!env.contains("CARGO_MANIFEST_DIR"), "{env}");
    }

    /// Runs in a process of its own, because nothing starts there any more.
    #[test]
    #[ignore = "not a test, but a process for one"]
    fn stop_programs_process() {
        let Ok(file) = std::env::var("MOAT_TEST_FILE") else {
            return;
        };
        // As Git with a program of its own.
        let script =
            format!("(trap 'sleep 0.3; rm {file}; exit' TERM; touch {file}; while :; do sleep 0.05; done) & wait");
        std::thread::spawn(move || {
            let result = output(&mut sh(&script), Duration::from_secs(60));
            println!("went on with {result:?}");
        });
        while !Path::new(&file).exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        stop_programs();
        println!("<{}>", Path::new(&file).exists());
    }

    #[test]
    fn programs_are_stopped_before_this_one_ends() {
        let file = std::env::temp_dir().join(format!("moat-stop-{}", std::process::id()));
        let mut process = Command::new(std::env::current_exe().expect("this program"));
        process
            .args([
                "--exact",
                "--ignored",
                "--nocapture",
                "user::tests::stop_programs_process",
            ])
            .env("MOAT_TEST_FILE", &file);
        let said = output(&mut process, Duration::from_secs(20)).expect("run");
        assert!(said.contains("<false>") && !said.contains("went on"), "{said}");
    }

    /// Runs in a process of its own, because it is for good.
    #[test]
    #[ignore = "not a test, but a process for one"]
    #[cfg(target_os = "linux")]
    fn without_root_process() {
        if std::env::var_os("SUDO_UID").is_none() {
            return;
        }
        let user = User::current().expect("user");
        assert_eq!(Uid::current().as_raw(), 65534);
        assert!(std::fs::File::open("/proc/1/environ").is_err());
        assert!(nix::unistd::setuid(Uid::from_raw(0)).is_err(), "there is no way back");
        let groups = output(user.command("id").arg("-G"), Duration::from_secs(20));
        println!("<{groups:?}>");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn root_is_given_up() {
        if !Uid::effective().is_root() {
            return;
        }
        let mut process = Command::new(std::env::current_exe().expect("this program"));
        process
            .args([
                "--exact",
                "--ignored",
                "--nocapture",
                "user::tests::without_root_process",
            ])
            .envs([("SUDO_UID", "65534"), ("SUDO_GID", "65534")]);
        let said = output(&mut process, Duration::from_secs(20)).expect("run");
        assert!(said.contains(r#"<Ok("65534\n")>"#), "{said}");
    }
}
