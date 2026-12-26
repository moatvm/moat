use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::fs::{FileType, Mode, OFlags};

use crate::cgroup::Cgroup;
use crate::config::{self, HostConfig, VmSpec};
use crate::error::Context;
use crate::firewall::Counters;
use crate::net::{self, Namespace};
use crate::slot::Slot;
use crate::vsock;
use crate::{Error, NewVm, Result};

pub use crate::net::Denials;

/// How much of the console is kept.
const CONSOLE: usize = 64 << 10;
/// How long Firecracker and the guest have to accept a vsock connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// This machine as a place for VMs.
#[derive(Debug)]
pub struct Host {
    config: HostConfig,
}

impl Host {
    /// Checks that VMs can run here and removes what sessions left behind that died without cleaning up.
    pub fn open(config: HostConfig) -> Result<Self> {
        let missing = |what: &str| Err(Error::Unsupported(what.to_owned()));
        if !cfg!(target_arch = "x86_64") {
            return missing("microVMs run only on x86_64 so far");
        }
        if !rustix::process::geteuid().is_root() {
            return missing("starting a microVM needs root, for the jailer and the VM's network");
        }
        if let Err(e) = File::options().read(true).write(true).open("/dev/kvm") {
            return missing(&format!("microVMs need KVM: /dev/kvm: {e}"));
        }
        if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
            return missing("microVMs need cgroup v2 at /sys/fs/cgroup");
        }
        let mut host = Self { config };
        for path in [
            &mut host.config.firecracker,
            &mut host.config.jailer,
            &mut host.config.kernel,
        ] {
            // The jailer names the jail after the binary's real name.
            *path = fs::canonicalize(&*path).context(|| path.display().to_string())?;
        }
        let jails = host.jails()?;
        fs::create_dir_all(&jails).context(|| format!("create {}", jails.display()))?;
        // Jails hold the disks of VMs, which are nobody's business.
        fs::set_permissions(host.config.dir.join("jail"), fs::Permissions::from_mode(0o700))
            .context(|| format!("restrict {}", jails.display()))?;
        for slot in Slot::unused().context(|| "look for crashed sessions".to_owned())? {
            Resources::of(&host, slot)?.release()?;
        }
        Ok(host)
    }

    fn jails(&self) -> Result<PathBuf> {
        let name = self.config.firecracker.file_name().unwrap_or_default();
        Ok(self.config.dir.join("jail").join(name))
    }

    /// Makes everything a VM needs, without starting it. When something fails, nothing is left, except that the file
    /// `spec.rootfs` may be gone.
    pub fn prepare(&self, spec: &VmSpec) -> Result<NewVm> {
        spec.check()?;
        let slot = Slot::claim().context(|| "find a slot for the VM".to_owned())?;
        let resources = Resources::of(self, slot)?;
        // Whatever a crashed session left under this number.
        resources.release()?;
        let network = &resources.network;
        resources
            .cgroup
            .create(&spec.cpu_max(), spec.memory_max())
            .context(|| "create the VM's cgroup".to_owned())?;
        network
            .create(resources.slot.uid())
            .context(|| "create the VM's network".to_owned())?;
        // First the subscription, then the sockets: no packet is stopped before somebody listens.
        let denials = network.denials().context(|| "read the firewall's log".to_owned())?;
        let sockets = network.sockets().context(|| "open the VM's sockets".to_owned())?;
        let largest_disk = self.fill_jail(spec, &resources)?;
        Ok(NewVm {
            vm: Prepared {
                firecracker: self.config.firecracker.clone(),
                jailer: self.config.jailer.clone(),
                jails: self.config.dir.join("jail"),
                console: spec.console,
                largest_disk,
                resources,
            },
            sockets,
            denials,
        })
    }

    /// Puts the kernel, the disks and the configuration into the chroot. Returns the size of the largest disk.
    fn fill_jail(&self, spec: &VmSpec, resources: &Resources) -> Result<u64> {
        let root = &resources.root;
        let uid = resources.slot.uid();
        fs::create_dir_all(root).context(|| format!("create {}", root.display()))?;

        let kernel = root.join(config::KERNEL);
        fs::hard_link(&self.config.kernel, &kernel)
            .or_else(|_| fs::copy(&self.config.kernel, &kernel).map(drop))
            .context(|| "put the kernel into the jail".to_owned())?;
        readable(&kernel)?;

        let rootfs = root.join(config::ROOTFS);
        let what = |path: &Path| {
            format!(
                "put {} into the jail (it has to be on the same file system)",
                path.display()
            )
        };
        fs::rename(&spec.rootfs, &rootfs).context(|| what(&spec.rootfs))?;
        let mut largest = size(&rootfs)?;
        give(&rootfs, uid)?;
        for (i, disk) in spec.disks.iter().enumerate() {
            let path = root.join(config::disk_name(i));
            // A link: the disk outlives the VM, and removing the jail removes only the link.
            fs::hard_link(&disk.path, &path).context(|| what(&disk.path))?;
            largest = largest.max(size(&path)?);
            if disk.read_only {
                readable(&path)?
            } else {
                give(&path, uid)?
            }
        }

        let path = root.join(config::CONFIG);
        fs::write(&path, spec.firecracker_config()?).context(|| format!("write {}", path.display()))?;
        readable(&path)?;
        Ok(largest)
    }
}

fn size(path: &Path) -> Result<u64> {
    let metadata = fs::symlink_metadata(path).context(|| path.display().to_string())?;
    if !metadata.is_file() {
        return Err(Error::Invalid(format!("{} is not a regular file", path.display())));
    }
    Ok(metadata.len())
}

/// Makes a file the VM's.
fn give(path: &Path, uid: u32) -> Result<()> {
    lchown(path, Some(uid), Some(uid))
        .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(0o600)))
        .context(|| format!("give {} to the VM's user", path.display()))
}

/// Checks that a file can be read, but not changed, by the VM's user, who owns nothing outside the jail.
fn readable(path: &Path) -> Result<()> {
    let mode = fs::symlink_metadata(path)
        .context(|| path.display().to_string())?
        .mode();
    if mode & 0o004 == 0 || mode & 0o002 != 0 {
        return Err(Error::Invalid(format!(
            "{} has to be readable for everybody and writable only for its owner (mode {:o})",
            path.display(),
            mode & 0o777
        )));
    }
    Ok(())
}

/// What a VM has on the host. All of it is named after the slot, so it can also be found without the session that
/// made it.
#[derive(Debug)]
struct Resources {
    cgroup: Cgroup,
    network: Namespace,
    /// The directory the jailer makes for this VM, and the chroot in it.
    jail: PathBuf,
    root: PathBuf,
    /// Last, so that the number is free only when everything else is gone.
    slot: Slot,
}

impl Resources {
    fn of(host: &Host, slot: Slot) -> Result<Self> {
        let name = slot.name();
        let jail = host.jails()?.join(&name);
        Ok(Self {
            cgroup: Cgroup::new(&name),
            network: Namespace::new(name),
            root: jail.join("root"),
            jail,
            slot,
        })
    }

    /// Ends the VM and removes everything. What is not there is fine.
    fn release(&self) -> Result<()> {
        let name = self.slot.name();
        // The process first: it uses the rest. If it cannot be ended, the rest stays too.
        self.cgroup
            .remove()
            .context(|| format!("remove the cgroup of {name}"))?;
        let network = self
            .network
            .delete()
            .context(|| format!("remove the network of {name}"));
        let jail = match fs::remove_dir_all(&self.jail) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other.context(|| format!("remove {}", self.jail.display())),
        };
        network.and(jail)
    }
}

impl Drop for Resources {
    fn drop(&mut self) {
        // Nobody is left to tell. The next Host::open tries again.
        let _ = self.release();
    }
}

/// A VM that has everything but a running Firecracker.
#[derive(Debug)]
pub struct Prepared {
    firecracker: PathBuf,
    jailer: PathBuf,
    jails: PathBuf,
    console: bool,
    largest_disk: u64,
    resources: Resources,
}

impl Prepared {
    /// Starts Firecracker. Returns when the guest begins to boot.
    pub fn boot(self) -> Result<Vm> {
        let watchdog = Watchdog::start(self.resources.cgroup.dir()).context(|| "start the watchdog".to_owned())?;
        let uid = self.resources.slot.uid().to_string();
        let mut command = Command::new(&self.jailer);
        command
            .args(["--id", &self.resources.slot.name(), "--uid", &uid, "--gid", &uid])
            .arg("--exec-file")
            .arg(&self.firecracker)
            .arg("--chroot-base-dir")
            .arg(&self.jails)
            .arg("--netns")
            .arg(self.resources.network.path())
            // The cgroup exists already, with its limits; the jailer only moves itself there.
            .args(["--cgroup-version", "2", "--parent-cgroup", &self.resources.cgroup.name])
            .args(["--resource-limit", "no-file=1024"])
            .args(["--resource-limit", &format!("fsize={}", self.largest_disk)])
            .arg("--new-pid-ns")
            .env_clear()
            // A signal from the terminal is for the session, not for the VM.
            .process_group(0);
        let firecracker = ["--", "--no-api", "--config-file", &format!("/{}", config::CONFIG)].map(str::to_owned);
        let console = if self.console {
            Some(Console::start(command.args(firecracker)).context(|| "run the jailer".to_owned())?)
        } else {
            net::run(command.arg("--daemonize").args(firecracker)).context(|| "run the jailer".to_owned())?;
            None
        };
        Ok(Vm {
            resources: self.resources,
            console,
            _watchdog: watchdog,
        })
    }
}

/// A running VM. Dropping it ends the VM and removes everything it had.
#[derive(Debug)]
pub struct Vm {
    resources: Resources,
    console: Option<Console>,
    /// After the resources, so that it watches until they are gone.
    _watchdog: Watchdog,
}

impl Vm {
    /// What the VM is called on this machine: its network namespace, its cgroup and its jail have this name. No other
    /// running VM has the same.
    pub fn name(&self) -> String {
        self.resources.slot.name()
    }

    /// Connects to a vsock port in the guest. Fails at once with [`io::ErrorKind::ConnectionRefused`] when nobody
    /// listens there, which is normal while the guest boots, and after one or two seconds when there is no answer.
    pub fn connect(&self, port: u32) -> io::Result<UnixStream> {
        let path = self.resources.root.join(config::VSOCK);
        let mut stream = connect_owned(&path, self.resources.slot.uid()).map_err(|e| match e.kind() {
            // Firecracker has not made it yet.
            io::ErrorKind::NotFound => io::Error::new(io::ErrorKind::ConnectionRefused, "the VM is not up yet"),
            _ => e,
        })?;
        let limit = Some(CONNECT_TIMEOUT);
        stream.set_read_timeout(limit)?;
        stream.set_write_timeout(limit)?;
        vsock::handshake(&mut stream, port, Instant::now() + CONNECT_TIMEOUT)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        Ok(stream)
    }

    /// Waits until the VM has ended, because the guest rebooted or Firecracker died. Returns whether it has when
    /// `timeout` is over; without one it waits as long as it takes.
    pub fn wait(&self, timeout: Option<Duration>) -> io::Result<bool> {
        self.resources.cgroup.wait_empty(timeout)
    }

    /// How many packets the firewall has stopped so far.
    pub fn counters(&self) -> io::Result<Counters> {
        self.resources.network.counters()
    }

    /// The last 64 KiB of what came from the serial console, if [`VmSpec::console`] is on. The guest writes this, so it
    /// is not fit for a terminal as it is.
    pub fn console(&self) -> Vec<u8> {
        self.console.as_ref().map_or_else(Vec::new, Console::read)
    }

    /// Ends the VM at once and removes everything it had, like dropping it, but says when something goes wrong.
    pub fn kill(self) -> Result<()> {
        self.resources.release()
    }
}

/// Connects to the Unix socket at `path`, which has to belong to `uid`.
///
/// The directory it is in belongs to the VM's user. If Firecracker was taken over, there could be a link to any other
/// socket of this machine instead, and this process is root. So the file is opened without following links, checked,
/// and then connected to through its descriptor, which nobody can exchange.
fn connect_owned(path: &Path, uid: u32) -> io::Result<UnixStream> {
    let file = rustix::fs::open(path, OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())?;
    let stat = rustix::fs::fstat(file.as_fd())?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Socket || stat.st_uid != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the vsock socket is not the one Firecracker makes",
        ));
    }
    UnixStream::connect(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Ends the VM when this process dies without doing it, for example by SIGKILL.
#[derive(Debug)]
struct Watchdog {
    process: Child,
}

impl Watchdog {
    fn start(cgroup: &Path) -> io::Result<Self> {
        // `read` returns when the other end of the pipe closes, which the kernel does when this process ends. The file
        // is opened before, so it is this cgroup's, even if another one gets its name later.
        let process = Command::new("sh")
            .args([
                "-c",
                r#"exec 3>"$1/cgroup.kill" && echo && read -r _; echo 1 >&3"#,
                "moat-watchdog",
            ])
            .arg(cgroup)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        let mut watchdog = Self { process };
        let ready = watchdog
            .process
            .stdout
            .take()
            .map_or(Ok(0), |mut out| out.read(&mut [0]))?;
        if ready == 0 {
            return Err(io::Error::other("it ended at once"));
        }
        Ok(watchdog)
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        drop(self.process.stdin.take());
        let _ = self.process.wait();
    }
}

/// The end of what the VM wrote to its serial console.
#[derive(Debug)]
struct Console {
    tail: Arc<Mutex<VecDeque<u8>>>,
}

impl Console {
    /// Runs the jailer with its output, and later Firecracker's, going to a buffer of limited size.
    fn start(command: &mut Command) -> io::Result<Self> {
        let (mut output, input) = io::pipe()?;
        let mut child = command
            .stdin(Stdio::null())
            .stdout(input.try_clone()?)
            .stderr(input)
            .spawn()?;
        // The command keeps its copies of the pipe, which would keep the reader below waiting forever.
        command.stdout(Stdio::null()).stderr(Stdio::null());
        let tail = Arc::new(Mutex::new(VecDeque::new()));
        let buffer = tail.clone();
        let reader = std::thread::spawn(move || {
            let mut chunk = [0; 4096];
            while let Ok(length @ 1..) = output.read(&mut chunk) {
                let Ok(mut tail) = buffer.lock() else { return };
                tail.extend(&chunk[..length]);
                let excess = tail.len().saturating_sub(CONSOLE);
                tail.drain(..excess);
            }
        });
        let console = Self { tail };
        let status = child.wait()?;
        if !status.success() {
            let _ = reader.join();
            let output = String::from_utf8_lossy(&console.read()).trim().to_owned();
            return Err(io::Error::other(format!("{status}: {output}")));
        }
        Ok(console)
    }

    fn read(&self) -> Vec<u8> {
        self.tail
            .lock()
            .map_or_else(|_| Vec::new(), |tail| tail.iter().copied().collect())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    use super::*;

    /// Needs no root: the test's own user plays the VM's.
    #[test]
    fn connects_only_to_the_vms_socket() {
        let dir = std::env::temp_dir().join(format!("moat-vsock-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create");
        let uid = rustix::process::geteuid().as_raw();
        let (real, link, file) = (dir.join("real"), dir.join("link"), dir.join("file"));
        let _listener = UnixListener::bind(&real).expect("listen");
        symlink(&real, &link).expect("link");
        fs::write(&file, "").expect("write");
        let kind = |path: &Path, uid| connect_owned(path, uid).map(drop).map_err(|e| e.kind());
        assert_eq!(kind(&real, uid), Ok(()));
        assert_eq!(
            kind(&real, uid + 1),
            Err(io::ErrorKind::PermissionDenied),
            "somebody else's socket"
        );
        assert_eq!(
            kind(&link, uid),
            Err(io::ErrorKind::PermissionDenied),
            "a link to a socket"
        );
        assert_eq!(kind(&file, uid), Err(io::ErrorKind::PermissionDenied), "a file");
        assert_eq!(kind(&dir.join("missing"), uid), Err(io::ErrorKind::NotFound));
        fs::remove_dir_all(&dir).expect("remove");
    }

    #[test]
    fn watchdog_acts_when_the_pipe_closes() {
        let dir = std::env::temp_dir().join(format!("moat-watchdog-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create");
        let kill = dir.join("cgroup.kill");
        let watchdog = Watchdog::start(&dir).expect("start");
        assert_eq!(fs::read_to_string(&kill).expect("read"), "", "it must wait");
        drop(watchdog);
        assert_eq!(fs::read_to_string(&kill).expect("read"), "1\n");
        fs::remove_dir_all(&dir).expect("remove");
        assert!(
            Watchdog::start(&dir).is_err(),
            "without a cgroup there is nothing to watch"
        );
    }
}
