//! Numbers for running VMs. Everything a VM has on the host is named after its slot: the user, the network namespace,
//! the cgroup and the jail.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rustix::fs::{FlockOperation, flock};

/// Where the locks are: the same place for all programs and all directories, because users, namespaces and cgroups
/// exist once per machine. Like those, it is empty after a reboot.
const DIR: &str = "/run/moat/slots";
/// Its parent, which only root may enter: whoever can open a lock file can also hold the lock.
const PARENT: &str = "/run/moat";
/// The most VMs at the same time.
pub const COUNT: u32 = 1024;
/// The user of slot 0. Nobody else may have these numbers, or they could do to a VM what its user can. So they are above
/// what is given away by default: the ranges for the containers of users (useradd: up to 600,100,000), for those of
/// systemd-nspawn (up to 1,879,048,191) and for the accounts of a domain (SSSD: up to 2,000,200,000). systemd uses the
/// numbers from 2,147,352,576 on for something else, and those from 2^31 on are trouble for some programs.
const FIRST_UID: u32 = 2_100_000_000;
/// Who may use which numbers in containers of their own.
const SUBORDINATE: [&str; 2] = ["/etc/subuid", "/etc/subgid"];

/// Whether `uid` is a user that VMs run as.
pub fn is_vm_user(uid: u32) -> bool {
    (FIRST_UID..FIRST_UID + COUNT).contains(&uid)
}

/// Fails if somebody may use the numbers of VMs in containers of their own.
pub fn check_users() -> io::Result<()> {
    for path in SUBORDINATE {
        let text = match fs::read(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io::Error::new(e.kind(), format!("{path}: {e}"))),
        };
        if let Some(line) = shares_users(&String::from_utf8_lossy(&text)) {
            let last = FIRST_UID + COUNT - 1;
            return Err(io::Error::other(format!(
                "{path} gives numbers away that belong to VMs, {FIRST_UID} to {last}: {line}"
            )));
        }
    }
    Ok(())
}

/// The first line of such a file, `name:first:count`, with a range that has numbers of VMs in it.
fn shares_users(text: &str) -> Option<&str> {
    let vms = u64::from(FIRST_UID)..u64::from(FIRST_UID + COUNT);
    text.lines().find(|line| {
        let mut fields = line.split(':').skip(1).map(|field| field.trim().parse::<u64>().ok());
        let (Some(Some(first)), Some(Some(count))) = (fields.next(), fields.next()) else {
            return false;
        };
        first < vms.end && first.saturating_add(count) > vms.start
    })
}

fn make_dir() -> io::Result<()> {
    fs::create_dir_all(PARENT)?;
    fs::set_permissions(PARENT, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(DIR)
}

/// A number no other running VM on this machine has, until it is dropped or the process dies.
#[derive(Debug)]
pub struct Slot {
    pub number: u32,
    _lock: File,
}

impl Slot {
    /// Takes the lowest free number.
    pub fn claim() -> io::Result<Self> {
        make_dir()?;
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

    /// All numbers that were in use at some time and are not now. The jails in the directory `jails` say so as well: they
    /// are still there after a restart of the machine, and the locks are not.
    pub fn unused(jails: &Path) -> io::Result<Vec<Self>> {
        make_dir()?;
        let mut numbers = BTreeSet::new();
        for (dir, prefix) in [(Path::new(DIR), ""), (jails, "moat-")] {
            for entry in fs::read_dir(dir)? {
                let name = entry?.file_name();
                let number: Option<u32> = name.to_str().and_then(|name| name.strip_prefix(prefix)?.parse().ok());
                numbers.extend(number.filter(|&number| number < COUNT));
            }
        }
        let slots = numbers
            .into_iter()
            .filter_map(|number| Self::try_claim(number).transpose());
        slots.collect()
    }

    fn try_claim(number: u32) -> io::Result<Option<Self>> {
        // The files are never removed: a lock on a file that is gone would lock nothing.
        let path = Path::new(DIR).join(number.to_string());
        let mut options = File::options();
        let lock = options
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_else_may_use_the_numbers_of_vms() {
        let last = FIRST_UID + COUNT - 1;
        for (range, is_shared) in [
            // What useradd gives to the first users, and the last it gives to anybody.
            ("100000:65536".to_owned(), false),
            ("427680:65536".to_owned(), false),
            ("600034464:65536".to_owned(), false),
            (format!("{}:1", FIRST_UID - 1), false),
            (format!("{}:1", last + 1), false),
            (format!("{FIRST_UID}:0"), false),
            (format!("{}:2", FIRST_UID - 1), true),
            (format!("{FIRST_UID}:1"), true),
            (format!("{last}:65536"), true),
            ("1:4294967294".to_owned(), true),
            (format!("{FIRST_UID}:18446744073709551615"), true),
            // Not a range.
            ("1".to_owned(), false),
            ("x:4294967294".to_owned(), false),
            (String::new(), false),
        ] {
            let line = format!("jane:{range}");
            let text = format!("# a comment\nroot:100000:65536\n\n{line}\n");
            assert_eq!(shares_users(&text), is_shared.then_some(line.as_str()), "{range}");
        }
        assert_eq!(shares_users(""), None);
    }

    #[test]
    #[ignore = "needs root: make test-root"]
    fn only_root_can_hold_a_slot() {
        // An older version, or somebody's umask, may have left it open.
        fs::create_dir_all(DIR).expect("create");
        fs::set_permissions(PARENT, fs::Permissions::from_mode(0o755)).expect("open the directory");
        let slot = Slot::claim().expect("claim");
        let mode = |path: &Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(Path::new(PARENT)), 0o700);
        let other = Slot::claim().expect("claim another");
        assert_ne!(slot.number, other.number);
        assert!(is_vm_user(slot.uid()) && is_vm_user(other.uid()));

        // What is in use is not among those that are left, and an old jail is.
        let jails = std::env::temp_dir().join(format!("moat-jails-{}", std::process::id()));
        for name in ["moat-1000", "moat-5000", "other"] {
            fs::create_dir_all(jails.join(name)).expect("create");
        }
        drop(other);
        let left = Slot::unused(&jails).expect("list");
        let left: Vec<_> = left.iter().map(|slot| slot.number).collect();
        assert!(left.contains(&1000) && !left.contains(&5000), "{left:?}");
        assert!(!left.contains(&slot.number), "{left:?}");
        fs::remove_dir_all(&jails).expect("remove");
        assert!(!is_vm_user(0) && !is_vm_user(1000) && !is_vm_user(FIRST_UID + COUNT));
    }
}
