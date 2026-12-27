//! The cgroup (v2) that holds a VM's Firecracker process: its limits, and the way to see whether it runs and to end it.

use std::fs::{self, File};
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use crate::Usage;

const ROOT: &str = "/sys/fs/cgroup";
/// The group all VMs are in.
const PARENT: &str = "moat";
/// The group of the processes that end a VM when its session dies. They are not in the session's own group, because
/// whoever stops that (systemd, for example) kills everything in it at once.
const WATCHDOGS: &str = "watchdogs";
/// Threads of Firecracker: one per CPU and a few of its own.
const MAX_THREADS: &str = "128";

/// One VM's cgroup.
#[derive(Debug)]
pub struct Cgroup {
    /// The path below the root of the hierarchy, as the jailer wants it.
    pub name: String,
    dir: PathBuf,
}

impl Cgroup {
    pub fn new(name: &str) -> Self {
        let name = format!("{PARENT}/{name}");
        Self {
            dir: Path::new(ROOT).join(&name),
            name,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The file through which a process joins the watchdogs. The group is there once a VM's was created.
    pub fn watchdogs() -> PathBuf {
        Path::new(ROOT).join(PARENT).join(WATCHDOGS).join("cgroup.procs")
    }

    pub fn create(&self, cpu_max: &str, memory_max: u64) -> io::Result<()> {
        let parent = Path::new(ROOT).join(PARENT);
        write(Path::new(ROOT), "cgroup.subtree_control", "+cpu +memory +pids")?;
        fs::create_dir_all(parent.join(WATCHDOGS))?;
        write(&parent, "cgroup.subtree_control", "+cpu +memory +pids")?;
        fs::create_dir(&self.dir)?;
        write(&self.dir, "cpu.max", cpu_max)?;
        write(&self.dir, "memory.max", &memory_max.to_string())?;
        write(&self.dir, "memory.oom.group", "1")?;
        write(&self.dir, "pids.max", MAX_THREADS)?;
        match write(&self.dir, "memory.swap.max", "0") {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()), // a kernel without swap
            other => other,
        }
    }

    /// The files that say what the group takes.
    pub fn usage(&self) -> io::Result<Usage> {
        Ok(Usage {
            cpu: File::open(self.dir.join("cpu.stat"))?,
            memory: File::open(self.dir.join("memory.stat"))?,
        })
    }

    /// Waits until no process is left in the group. Returns whether that is so when `timeout` is over; without one it
    /// waits as long as it takes.
    pub fn wait_empty(&self, timeout: Option<Duration>) -> io::Result<bool> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut events = match File::open(self.dir.join("cgroup.events")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
            other => other?,
        };
        loop {
            // The kernel wakes a poll up when the file has changed since it was last read.
            let mut text = String::new();
            events.rewind()?;
            events.read_to_string(&mut text)?;
            if text.lines().any(|line| line == "populated 0") {
                return Ok(true);
            }
            let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            if left == Some(Duration::ZERO) {
                return Ok(false);
            }
            let left = left
                .map(Timespec::try_from)
                .transpose()
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            match poll(&mut [PollFd::new(&events, PollFlags::PRI)], left.as_ref()) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Kills everything in the group and removes it, if it is there.
    pub fn remove(&self) -> io::Result<()> {
        if !self.dir.exists() {
            return Ok(());
        }
        write(&self.dir, "cgroup.kill", "1")?;
        if !self.wait_empty(Some(Duration::from_secs(10)))? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the VM's process does not end after SIGKILL",
            ));
        }
        fs::remove_dir(&self.dir)
    }
}

fn write(dir: &Path, file: &str, value: &str) -> io::Result<()> {
    let path = dir.join(file);
    fs::write(&path, value).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}
