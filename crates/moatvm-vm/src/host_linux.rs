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
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use crate::base;
use crate::cgroup::Cgroup;
use crate::command;
use crate::config::{self, HostConfig, VmSpec};
use crate::disk;
use crate::error::Context;
use crate::kept::{self, Kept};
use crate::net::Namespace;
use crate::slot::{self, Slot};
use crate::vsock::{self, CONNECT_TIMEOUT};
use crate::{Error, Forgotten, NewVm, Result};
use moatvm_net::Counters;

pub use crate::base::Base;
pub use crate::net::Denials;

/// The directory with the disks that VMs pass on, below that of the [`HostConfig`].
const KEPT: &str = "kept";
/// How much of the console is kept.
const CONSOLE: usize = 64 << 10;
/// How long the end of a VM waits for its watchdog.
const WATCHDOG_TIMEOUT: Duration = Duration::from_secs(2);
/// How many slots with leftovers that cannot be removed a new VM skips.
const MAX_BROKEN_SLOTS: usize = 16;

/// This machine as a place for VMs.
#[derive(Debug)]
pub struct Host {
    config: HostConfig,
    problems: Vec<Error>,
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
        slot::check_users().context(|| "choose users for VMs".to_owned())?;
        let mut host = Self {
            config,
            problems: Vec::new(),
        };
        for path in [
            &mut host.config.firecracker,
            &mut host.config.jailer,
            &mut host.config.kernel,
            &mut host.config.mke2fs,
        ] {
            // The jailer names the jail after the binary's real name.
            *path = fs::canonicalize(&*path).context(|| path.display().to_string())?;
        }
        let jails = host.jails()?;
        fs::create_dir_all(&jails).context(|| format!("create {}", jails.display()))?;
        // Jails hold the disks of VMs, which are nobody's business.
        fs::set_permissions(host.config.dir.join("jail"), fs::Permissions::from_mode(0o700))
            .context(|| format!("restrict {}", jails.display()))?;
        for slot in Slot::unused(&jails).context(|| "look for crashed sessions".to_owned())? {
            if let Err(e) = Resources::of(&host, slot)?.clean() {
                host.problems.push(e);
            }
        }
        if let Err(e) = base::remove_old(&host.bases()).context(|| "remove old copies of images".to_owned()) {
            host.problems.push(e);
        }
        if let Err(e) = remove_old_kept(&host.config.dir).context(|| "remove old sign-ins".to_owned()) {
            host.problems.push(e);
        }
        Ok(host)
    }

    /// What earlier sessions left behind and [`Host::open`] could not remove, in the worst case a VM that cannot be
    /// ended. It does not get in the way of new VMs, but the user should know.
    pub fn problems(&self) -> &[Error] {
        &self.problems
    }

    fn jails(&self) -> Result<PathBuf> {
        let name = self.config.firecracker.file_name().unwrap_or_default();
        Ok(self.config.dir.join("jail").join(name))
    }

    fn bases(&self) -> PathBuf {
        bases(&self.config.dir)
    }

    /// The small disk with this number that VMs of `user` pass on to each other, or nothing if one that runs has it.
    pub fn kept(&self, user: u32, number: u64) -> Result<Option<Kept>> {
        let dir = kept_of(&self.config.dir, user);
        kept::take(&dir, number).context(|| "open the disk for the sign-in".to_owned())
    }

    /// Removes one of those disks of `user`, in the directory `dir` of a [`HostConfig`], and returns whether there was one.
    pub fn forget_kept(dir: &Path, user: u32, number: u64) -> Result<bool> {
        kept::forget(&kept_of(dir, user), number).context(|| "remove the sign-in".to_owned())
    }

    /// Removes the copies of images that there are for the VMs of `user`, in the directory `dir` of a [`HostConfig`]. VMs
    /// that run or are just starting keep theirs, and one that somebody makes right now stays. This needs nothing of what
    /// VMs need. It may have to wait for a moment, and asks `go_on` meanwhile, as [`Host::base`] does.
    pub fn forget(dir: &Path, user: u32, go_on: &dyn Fn() -> io::Result<()>) -> Result<Forgotten> {
        base::forget(&bases(dir), user, go_on).context(|| "remove the copies of images".to_owned())
    }

    /// The copy of `image`, an ext4 file system with an init process, that the VMs of `user` start from. The first time
    /// it has to be made.
    ///
    /// `size` is the size of the image. It is refused if it has another one by now, so a caller with a limit has to look
    /// only once. Copying can take long, so this asks `go_on` again and again, and ends with its error.
    pub fn base(&self, user: u32, image: &File, size: u64, go_on: &dyn Fn() -> io::Result<()>) -> Result<Base> {
        base::get(&self.bases(), user, image, size, go_on)
    }

    /// Makes everything a VM needs, without starting it. What the VM reads is in `base`, and what it writes goes to a disk
    /// of its own. When something fails, nothing is left.
    pub fn prepare(&self, spec: &VmSpec, base: Base) -> Result<NewVm> {
        spec.check()?;
        let resources = self.free_slot()?;
        let network = &resources.network;
        resources
            .cgroup
            .create(&spec.cpu_max(), spec.memory_max())
            .context(|| "create the VM's cgroup".to_owned())?;
        let usage = resources
            .cgroup
            .usage()
            .context(|| "open what the kernel counts for the VM".to_owned())?;
        network
            .create(resources.slot.uid())
            .context(|| "create the VM's network".to_owned())?;
        // First the subscription, then the sockets: no packet is stopped before somebody listens.
        let denials = network.denials().context(|| "read the firewall's log".to_owned())?;
        let sockets = network.sockets().context(|| "open the VM's sockets".to_owned())?;
        let largest_disk = self.fill_jail(spec, base, &resources)?;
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
            usage,
        })
    }

    /// A slot with nothing in it. If what a crashed session left under a number cannot be removed, it takes the next.
    fn free_slot(&self) -> Result<Resources> {
        let mut broken = 0;
        loop {
            let slot = Slot::claim().context(|| "find a slot for the VM".to_owned())?;
            match Resources::of(self, slot)?.clean() {
                Err(_) if broken < MAX_BROKEN_SLOTS => broken += 1,
                other => return other,
            }
        }
    }

    /// Puts the kernel, the disks and the configuration into the chroot. Returns the size of the largest disk.
    fn fill_jail(&self, spec: &VmSpec, base: Base, resources: &Resources) -> Result<u64> {
        let root = &resources.root;
        let uid = resources.slot.uid();
        fs::create_dir_all(root).context(|| format!("create {}", root.display()))?;

        let kernel = root.join(config::KERNEL);
        fs::hard_link(&self.config.kernel, &kernel)
            .or_else(|_| fs::copy(&self.config.kernel, &kernel).map(drop))
            .context(|| "put the kernel into the jail".to_owned())?;
        readable(&kernel)?;

        // A link: all VMs that start from this image read the same file, and the host has it in memory only once.
        let path = root.join(config::BASE);
        fs::hard_link(&base.path, &path).context(|| "put the image into the jail".to_owned())?;
        readable(&path)?;
        // The link keeps the file, whatever happens to the copy now.
        drop(base);

        let scratch = root.join(config::SCRATCH);
        disk::make_scratch(&self.config.mke2fs, &scratch, spec.scratch_size)
            .context(|| "make the disk for what the VM writes".to_owned())?;
        let mut largest = spec.scratch_size;
        give(&scratch, uid)?;
        for (i, disk) in spec.disks.iter().enumerate() {
            let path = root.join(config::disk_name(i));
            // A link: the disk outlives the VM, and removing the jail removes only the link.
            fs::hard_link(&disk.path, &path).context(|| {
                format!(
                    "put {} into the jail (it has to be on the same file system)",
                    disk.path.display()
                )
            })?;
            largest = largest.max(size(&path)?);
            if disk.read_only {
                // A disk that an earlier VM could write to belongs to that VM's user, and a later VM can have the same.
                if slot::is_vm_user(owner(&path)?) {
                    lchown(&path, Some(0), Some(0)).context(|| format!("take {} back", path.display()))?;
                }
                readable(&path)?;
            } else {
                give(&path, uid)?;
            }
        }

        let path = root.join(config::CONFIG);
        // Not by the umask, which sudo takes from the user: Firecracker does not run as root and has to read this.
        fs::write(&path, spec.firecracker_config()?)
            .and_then(|()| fs::set_permissions(&path, fs::Permissions::from_mode(0o644)))
            .context(|| format!("write {}", path.display()))?;
        readable(&path)?;
        Ok(largest)
    }
}

/// Where the disks are that VMs of `user` pass on to each other.
fn kept_of(dir: &Path, user: u32) -> PathBuf {
    dir.join(KEPT).join(user.to_string())
}

/// Removes those that no VM had for a long time, for all users.
fn remove_old_kept(dir: &Path) -> io::Result<()> {
    match fs::read_dir(dir.join(KEPT)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        users => users?.try_for_each(|user| kept::remove_old(&user?.path())),
    }
}

fn bases(dir: &Path) -> PathBuf {
    dir.join("bases")
}

fn size(path: &Path) -> Result<u64> {
    let metadata = fs::symlink_metadata(path).context(|| path.display().to_string())?;
    if !metadata.is_file() {
        return Err(Error::Invalid(format!("{} is not a regular file", path.display())));
    }
    Ok(metadata.len())
}

fn owner(path: &Path) -> Result<u32> {
    let metadata = fs::symlink_metadata(path).context(|| path.display().to_string())?;
    Ok(metadata.uid())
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

    /// Removes what is left under this number from before. If that fails, the number stays taken until this process
    /// ends: every later VM would run into the same, and get the same user as what is left.
    fn clean(self) -> Result<Self> {
        match self.release() {
            Ok(()) => Ok(self),
            Err(e) => {
                std::mem::forget(self);
                Err(e)
            }
        }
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
    /// See [`Vm::name`].
    pub fn name(&self) -> String {
        self.resources.slot.name()
    }

    /// Starts Firecracker. Returns when the guest begins to boot.
    pub fn boot(self) -> Result<Vm> {
        let cgroup = self.resources.cgroup.dir();
        let watchdog = Watchdog::start(&cgroup.join("cgroup.kill"), cgroup, &Cgroup::watchdogs())
            .context(|| "start the watchdog".to_owned())?;
        let uid = self.resources.slot.uid().to_string();
        // The jailer is in the cgroup before it does anything, so the watchdog also reaches it while it starts. If the
        // cgroup is gone already, nothing starts.
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", r#"echo $$ > "$1" && shift && exec "$@""#, "moat-jailer"])
            .arg(cgroup.join("cgroup.procs"))
            .arg(&self.jailer)
            .args(["--id", &self.resources.slot.name(), "--uid", &uid, "--gid", &uid])
            .arg("--exec-file")
            .arg(&self.firecracker)
            .arg("--chroot-base-dir")
            .arg(&self.jails)
            .arg("--netns")
            .arg(self.resources.network.path())
            // Where it already is. Otherwise the jailer would look for a place of its own.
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
            command::run(command.arg("--daemonize").args(firecracker)).context(|| "run the jailer".to_owned())?;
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
        vsock::connect(self.connect_device()?, port)
    }

    /// The first half of [`Vm::connect`]: a connection to Firecracker's vsock device, before anything was sent. For a
    /// process that shall not read what comes from a guest; [`crate::connect_port`] is the other half.
    pub fn connect_device(&self) -> io::Result<UnixStream> {
        let path = self.resources.root.join(config::VSOCK);
        connect_owned(&path, self.resources.slot.uid()).map_err(|e| match e.kind() {
            // Firecracker has not made it yet.
            io::ErrorKind::NotFound => io::Error::new(io::ErrorKind::ConnectionRefused, "the VM is not up yet"),
            _ => e,
        })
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
    let address = SocketAddrUnix::new(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let socket = rustix::net::socket_with(AddressFamily::UNIX, SocketType::STREAM, SocketFlags::CLOEXEC, None)?;
    // Also for connecting: that waits as long as the other side does not accept what is in its queue.
    set_socket_timeout(&socket, Timeout::Send, Some(CONNECT_TIMEOUT))?;
    match rustix::net::connect(&socket, &address) {
        Err(rustix::io::Errno::AGAIN) => Err(io::ErrorKind::TimedOut.into()),
        other => Ok(other.map(|()| socket.into())?),
    }
}

/// Ends the VM when this process dies without doing it, for example by SIGKILL.
#[derive(Debug)]
struct Watchdog {
    process: Child,
}

impl Watchdog {
    /// `kill` is the file that ends everything in the cgroup `dir`, `home` the one through which the watchdog joins a
    /// cgroup of its own.
    ///
    /// It ignores the signals that end the session with everything around it. `read` returns when the other end of the
    /// pipe closes, which the kernel does when the session's process ends. The file is opened before, so it is this
    /// cgroup's, even if another one gets its name later: once the cgroup is gone, writing to it fails. Removing the
    /// cgroup keeps out a jailer that was about to join.
    fn start(kill: &Path, dir: &Path, home: &Path) -> io::Result<Self> {
        const SCRIPT: &str = r#"
            trap '' HUP INT TERM
            echo $$ > "$3" && exec 3> "$1" && echo || exit 1
            read -r _
            while echo 1 >&3 && ! rmdir "$2"; do sleep 0.1; done
        "#;
        let process = Command::new("/bin/sh")
            .args(["-c", SCRIPT, "moat-watchdog"])
            .args([kill, dir, home])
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
    /// Normally the cgroup is gone by now and the watchdog ends at once. If the cgroup cannot be removed, the watchdog
    /// goes on trying without this process: the caller has the error, and must not wait for something that may never
    /// happen.
    fn drop(&mut self) {
        drop(self.process.stdin.take());
        let deadline = Instant::now() + WATCHDOG_TIMEOUT;
        while matches!(self.process.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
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

    use rustix::process::{Pid, Signal};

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
    fn a_full_queue_does_not_block() {
        let dir = std::env::temp_dir().join(format!("moat-queue-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create");
        let path = dir.join("socket");
        let listener = UnixListener::bind(&path).expect("listen");
        rustix::net::listen(&listener, 1).expect("shorten the queue");
        let uid = rustix::process::geteuid().as_raw();
        let started = Instant::now();
        // Nobody accepts.
        let mut waiting = Vec::new();
        let error = loop {
            match connect_owned(&path, uid) {
                Ok(stream) => waiting.push(stream),
                Err(e) => break e,
            }
            assert!(waiting.len() < 10, "the queue is never full");
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < 5 * CONNECT_TIMEOUT, "{:?}", started.elapsed());
        fs::remove_dir_all(&dir).expect("remove");
    }

    #[test]
    fn watchdog_acts_when_the_pipe_closes() {
        let dir = std::env::temp_dir().join(format!("moat-watchdog-{}", std::process::id()));
        let cgroup = dir.join("cgroup");
        fs::create_dir_all(&cgroup).expect("create");
        let (kill, home) = (dir.join("cgroup.kill"), dir.join("cgroup.procs"));
        let watchdog = Watchdog::start(&kill, &cgroup, &home).expect("start");
        let pid = watchdog.process.id();
        assert_eq!(fs::read_to_string(&home).expect("read"), format!("{pid}\n"));
        // What reaches everything that belongs to the session, when somebody ends it.
        for signal in [Signal::TERM, Signal::HUP, Signal::INT] {
            let pid = Pid::from_child(&watchdog.process);
            rustix::process::kill_process(pid, signal).expect("send a signal");
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(fs::read_to_string(&kill).expect("read"), "", "it must wait");
        drop(watchdog);
        assert_eq!(fs::read_to_string(&kill).expect("read"), "1\n");
        assert!(!cgroup.exists(), "nothing may join the cgroup any more");
        fs::remove_dir_all(&dir).expect("remove");
        assert!(
            Watchdog::start(&kill, &cgroup, &home).is_err(),
            "without a cgroup there is nothing to watch"
        );
    }

    /// The processes are ended before the cgroup can be removed.
    #[test]
    fn watchdog_tries_until_the_cgroup_is_empty() {
        let dir = std::env::temp_dir().join(format!("moat-retry-{}", std::process::id()));
        let process = dir.join("cgroup/process");
        fs::create_dir_all(&process).expect("create");
        let (kill, home) = (dir.join("cgroup.kill"), dir.join("cgroup.procs"));
        let watchdog = Watchdog::start(&kill, &dir.join("cgroup"), &home).expect("start");
        std::thread::scope(|s| {
            s.spawn(|| drop(watchdog));
            std::thread::sleep(Duration::from_millis(300));
            fs::remove_dir(&process).expect("remove");
        });
        assert!(fs::read_to_string(&kill).expect("read").lines().count() > 1);
        assert!(!dir.join("cgroup").exists());
        fs::remove_dir_all(&dir).expect("remove");
    }

    #[test]
    fn a_cgroup_that_stays_does_not_block_the_session() {
        let dir = std::env::temp_dir().join(format!("moat-stays-{}", std::process::id()));
        let (cgroup, process) = (dir.join("cgroup"), dir.join("cgroup/process"));
        fs::create_dir_all(&process).expect("create");
        let (kill, home) = (dir.join("cgroup.kill"), dir.join("cgroup.procs"));
        let watchdog = Watchdog::start(&kill, &cgroup, &home).expect("start");
        let start = Instant::now();
        drop(watchdog);
        assert!(start.elapsed() < WATCHDOG_TIMEOUT * 3, "{:?}", start.elapsed());
        assert!(cgroup.exists());

        fs::remove_dir(&process).expect("remove");
        let deadline = Instant::now() + Duration::from_secs(10);
        while cgroup.exists() {
            assert!(Instant::now() < deadline, "the watchdog has given up");
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::remove_dir_all(&dir).expect("remove");
    }
}
