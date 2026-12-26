//! Numbers for running VMs. Everything a VM has on the host is named after its slot: the user, the network namespace,
//! the cgroup and the jail.

use std::fs::{self, File};
use std::io;
use std::path::Path;

use rustix::fs::{FlockOperation, flock};

/// Where the locks are: the same place for all programs and all directories, because users, namespaces and cgroups
/// exist once per machine. Like those, it is empty after a reboot.
const DIR: &str = "/run/moat/slots";
/// The most VMs at the same time.
pub const COUNT: u32 = 1024;
/// The user of slot 0. Above the ranges that distributions give to users and containers by default.
const FIRST_UID: u32 = 430_000;

/// A number no other running VM on this machine has, until it is dropped or the process dies.
#[derive(Debug)]
pub struct Slot {
    pub number: u32,
    _lock: File,
}

impl Slot {
    /// Takes the lowest free number.
    pub fn claim() -> io::Result<Self> {
        fs::create_dir_all(DIR)?;
        for number in 0..COUNT {
            if let Some(slot) = Self::try_claim(number)? {
                return Ok(slot);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::QuotaExceeded,
            format!("{COUNT} VMs are running already"),
        ))
    }

    /// All numbers that were in use at some time and are not now.
    pub fn unused() -> io::Result<Vec<Self>> {
        fs::create_dir_all(DIR)?;
        let mut out = Vec::new();
        for entry in fs::read_dir(DIR)? {
            if let Some(number) = entry?.file_name().to_str().and_then(|n| n.parse().ok()) {
                out.extend(Self::try_claim(number)?);
            }
        }
        Ok(out)
    }

    fn try_claim(number: u32) -> io::Result<Option<Self>> {
        // The files are never removed: a lock on a file that is gone would lock nothing.
        let path = Path::new(DIR).join(number.to_string());
        let lock = File::options().create(true).truncate(false).write(true).open(path)?;
        match flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(Self { number, _lock: lock })),
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn uid(&self) -> u32 {
        FIRST_UID + self.number
    }

    /// The name for namespace, cgroup and jail.
    pub fn name(&self) -> String {
        format!("moat-{}", self.number)
    }
}
