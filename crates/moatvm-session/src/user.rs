//! The person at this machine, who owns the repository. Moat runs as root in phase 1; what it does with the user's
//! files it does as the user.

#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{chown, fchown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use moatvm_proto::printable;
use nix::unistd::Uid;
#[cfg(target_os = "linux")]
use nix::unistd::{Gid, initgroups, setgid, setgroups, setuid};
use rustix::process::{Pid, Signal, kill_process_group};

use crate::Error;

/// How much of what a program writes is kept. Everything we ask Git for is short.
const MAX_OUTPUT: u64 = 1 << 20;

/// Who runs programs such as Git.
#[derive(Clone, Debug)]
pub struct User {
    /// Set if this process is root on behalf of somebody else.
    switch_to: Option<(u32, u32)>,
    home: PathBuf,
}

impl User {
    /// The user who called `sudo`, or the one this process runs as.
    pub fn current() -> Result<Self, Error> {
        let id = |name| std::env::var(name).ok()?.parse::<u32>().ok();
        let switch_to = match (id("SUDO_UID"), id("SUDO_GID")) {
            (Some(uid), Some(gid)) if uid != 0 && Uid::effective().is_root() => Some((uid, gid)),
            _ => None,
        };
        let uid = switch_to.map_or_else(Uid::effective, |(uid, _)| Uid::from_raw(uid));
        let entry = nix::unistd::User::from_uid(uid).map_err(|e| Error::io("look up the user", e.into()))?;
        Ok(Self {
            switch_to,
            home: entry.map_or_else(|| PathBuf::from("/"), |entry| entry.dir),
        })
    }

    /// Gives up root for good if this process has it only on behalf of the user.
    pub fn without_root(self) -> Result<Self, Error> {
        if let Some((uid, gid)) = self.switch_to {
            become_user(uid, gid).map_err(|e| Error::io("go on without root", e.into()))?;
        }
        Ok(Self {
            switch_to: None,
            ..self
        })
    }

    pub fn uid(&self) -> u32 {
        self.switch_to.map_or_else(|| Uid::effective().as_raw(), |(uid, _)| uid)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn with_home(self, home: &Path) -> Self {
        Self {
            home: home.to_owned(),
            ..self
        }
    }

    /// A program that runs as the user. It gets a fresh environment: ours can hold credentials.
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
        if let Some((uid, gid)) = self.switch_to {
            // The standard library also drops the supplementary groups of root.
            command.uid(uid).gid(gid);
        }
        command
    }

    /// Makes a file the user's. By its descriptor: a process of the user could put a link in its place, and we are root.
    pub fn give_file(&self, file: &File) -> io::Result<()> {
        match self.switch_to {
            Some((uid, gid)) => fchown(file, Some(uid), Some(gid)),
            None => Ok(()),
        }
    }

    /// Makes something the user's that is in a directory only root can change.
    pub fn give(&self, path: &Path) -> io::Result<()> {
        match self.switch_to {
            Some((uid, gid)) => chown(path, Some(uid), Some(gid)),
            None => Ok(()),
        }
    }

    /// Makes a directory that only the user (and root) can look into.
    pub fn private_dir(&self, path: &Path) -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)?;
        self.give(path)
    }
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

/// There are no sessions on other systems so far.
#[cfg(not(target_os = "linux"))]
fn become_user(_: u32, _: u32) -> nix::Result<()> {
    Err(nix::errno::Errno::ENOTSUP)
}

/// Runs a program and returns what it printed. After `limit` it is killed, with everything it started.
///
/// Its error messages can quote what the guest wrote, so they are escaped.
pub fn output(command: &mut Command, limit: Duration) -> Result<String, String> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("{}: {e}", command.get_program().display()))?;
    let (stdout, stderr) = (collect(child.stdout.take()), collect(child.stderr.take()));
    let status = wait(&mut child, limit);
    let text = |thread: std::thread::JoinHandle<Vec<u8>>| {
        String::from_utf8_lossy(&thread.join().unwrap_or_default()).into_owned()
    };
    let (stdout, stderr) = (text(stdout), text(stderr));
    match status.map_err(|e| e.to_string())? {
        Some(status) if status.success() => Ok(stdout),
        Some(status) if stderr.trim().is_empty() => Err(status.to_string()),
        Some(_) => Err(printable(stderr.trim())),
        None => Err(format!("it took longer than {} seconds", limit.as_secs())),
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

fn wait(child: &mut Child, limit: Duration) -> io::Result<Option<std::process::ExitStatus>> {
    let until = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= until {
            if let Some(group) = Pid::from_raw(child.id().cast_signed()) {
                let _ = kill_process_group(group, Signal::KILL);
            }
            child.wait()?;
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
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

    #[test]
    fn programs_do_not_get_our_environment() {
        // Cargo sets this for every test.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let env = output(&mut sh("env"), Duration::from_secs(20)).expect("env");
        assert!(!env.contains("CARGO_MANIFEST_DIR"), "{env}");
    }

    /// Runs in a process of its own, because it is for good.
    #[test]
    #[ignore = "not a test, but a process for one"]
    #[cfg(target_os = "linux")]
    fn without_root_process() {
        if std::env::var_os("SUDO_UID").is_none() {
            return;
        }
        let user = User::current().expect("user").without_root().expect("without root");
        assert_eq!((user.uid(), user.switch_to), (65534, None));
        assert!(File::open("/proc/1/environ").is_err());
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
