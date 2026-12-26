//! VMs with Apple's Virtualization.framework. The design is in `docs/vm-macos.md`.

use std::collections::VecDeque;
use std::fs::{self, DirBuilder, File, TryLockError};
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use moatvm_net::{Counters, Denial, Services};
use moatvm_stack::{Config, Connections, NetworkProcess, Outside, Queries, frame_sockets};

use crate::config::{BASE, GUEST_MAC, HOST_MAC, HostConfig, SCRATCH, VmSpec};
use crate::disk::{copy_blocks, make_scratch};
use crate::error::Context;
use crate::vz::{Hardware, Machine};
use crate::{Error, GUEST_ADDRESS, HOST_ADDRESS, NETWORK_PROCESS, NewVm, PREFIX_LENGTH, Result};

/// How much of the console is kept.
const CONSOLE: usize = 64 << 10;
/// How long the guest has to accept a vsock connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// How often to look whether the VM and its network process are still there.
const WATCH: Duration = Duration::from_millis(100);
/// TCP connections that the guest can have at a time, over all services.
const CONNECTIONS: usize = 1024;
/// The oldest macOS that this is made for.
const MACOS: isize = 26;

/// This machine as a place for VMs.
#[derive(Debug)]
pub struct Host {
    config: HostConfig,
    problems: Vec<Error>,
}

impl Host {
    /// Checks that VMs can run here and removes the files of sessions that died without cleaning up. Their VMs are gone:
    /// macOS ends a VM with the process that made it.
    pub fn open(config: HostConfig) -> Result<Self> {
        let missing = |what: &str| Err(Error::Unsupported(what.to_owned()));
        if !cfg!(target_arch = "aarch64") {
            return missing("microVMs on macOS need Apple silicon");
        }
        let version = objc2_foundation::NSProcessInfo::processInfo().operatingSystemVersion();
        if version.majorVersion < MACOS {
            return missing(&format!("microVMs need macOS {MACOS} or newer"));
        }
        if !Machine::is_supported() {
            return missing("this Mac cannot run VMs. A Mac that is a VM itself usually cannot");
        }
        for file in [&config.kernel, &config.network_process, &config.mke2fs] {
            File::open(file).context(|| format!("open {}", file.display()))?;
        }
        let what = || format!("create {}", config.dir.display());
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&config.dir)
            .context(what)?;
        let mut problems = Vec::new();
        let _one_at_a_time = lock(&config.dir)?;
        for entry in fs::read_dir(&config.dir).context(what)?.flatten() {
            let path = entry.path();
            if path.is_dir()
                && !in_use(&path)
                && let Err(e) = fs::remove_dir_all(&path).context(|| format!("remove {}", path.display()))
            {
                problems.push(e);
            }
        }
        Ok(Self { config, problems })
    }

    /// What earlier sessions left behind and [`Host::open`] could not remove.
    pub fn problems(&self) -> &[Error] {
        &self.problems
    }

    /// Makes everything a VM needs, and starts the process for its network, but not the VM. What the VM reads is in
    /// `image`, an ext4 file system with an init process, and what it writes goes to a disk of its own. When something
    /// fails, nothing is left.
    ///
    /// `made` gets the directory with all files of the VM as soon as there is one. A process that ends without dropping the
    /// VM has to remove it.
    pub fn prepare(&self, spec: &VmSpec, image: &File, made: &dyn Fn(&Path)) -> Result<NewVm> {
        spec.check()?;
        let files = Files::create(&self.config.dir)?;
        made(&files.dir);
        let (base, scratch) = (files.dir.join(BASE), files.dir.join(SCRATCH));
        // A clone, which costs nothing, so there is no need to share one. Nobody else can enter the directory.
        image
            .metadata()
            .and_then(|metadata| copy_blocks(image, &base, metadata.len(), &|| Ok(())))
            .context(|| "copy the image".to_owned())?;
        make_scratch(&self.config.mke2fs, &scratch, spec.scratch_size)
            .context(|| "make the disk for what the VM writes".to_owned())?;

        let what = || "start the VM's network".to_owned();
        let (vm_end, stack_end) = frame_sockets().context(what)?;
        let mut command = Command::new(&self.config.network_process);
        command.arg(NETWORK_PROCESS);
        let network = Config {
            host: HOST_ADDRESS,
            host_mac: mac(HOST_MAC),
            guest: GUEST_ADDRESS,
            guest_mac: mac(GUEST_MAC),
            prefix_length: PREFIX_LENGTH,
            connections: CONNECTIONS,
        };
        let (process, services, denials) = NetworkProcess::start(command, stack_end, &network).context(what)?;
        let counters = Arc::default();
        Ok(NewVm {
            vm: Prepared {
                kernel: self.config.kernel.clone(),
                spec: spec.clone(),
                base,
                scratch,
                frames: vm_end,
                process,
                counters: Arc::clone(&counters),
                files,
            },
            sockets: Sockets(services),
            denials: Denials { denials, counters },
        })
    }
}

/// `06:00:c6:12:00:02` as bytes.
fn mac(text: &str) -> [u8; 6] {
    let mut bytes = text.split(':').map(|byte| u8::from_str_radix(byte, 16).unwrap_or(0));
    std::array::from_fn(|_| bytes.next().unwrap_or(0))
}

/// Keeps others from making or removing directories in `dir`, until it is dropped.
fn lock(dir: &Path) -> Result<File> {
    let path = dir.join(".lock");
    let what = || format!("lock {}", path.display());
    let file = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .context(what)?;
    file.lock().context(what)?;
    Ok(file)
}

/// Whether a live process has the files of a VM.
fn in_use(dir: &Path) -> bool {
    File::open(dir.join("lock")).is_ok_and(|file| matches!(file.try_lock(), Err(TryLockError::WouldBlock)))
}

/// The directory of a VM, with a lock that lives as long as this process.
#[derive(Debug)]
struct Files {
    name: String,
    dir: PathBuf,
    _lock: File,
}

impl Files {
    fn create(parent: &Path) -> Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let _one_at_a_time = lock(parent)?;
        let name = format!("moat-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let dir = parent.join(&name);
        let what = || format!("create {}", dir.display());
        DirBuilder::new().mode(0o700).create(&dir).context(what)?;
        let lock = File::create_new(dir.join("lock")).context(what)?;
        lock.lock().context(what)?;
        Ok(Self { name, dir, _lock: lock })
    }

    fn remove(&self) -> Result<()> {
        match fs::remove_dir_all(&self.dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                Err(e).context(|| format!("remove {}", self.dir.display()))
            }
            _ => Ok(()),
        }
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        // Nobody is left to tell. The next Host::open tries again.
        let _ = self.remove();
    }
}

/// What the guest can reach.
#[derive(Debug)]
pub struct Sockets(Outside);

impl Sockets {
    /// For the proxy and the resolver. Has to be called in the context of a tokio runtime.
    pub fn into_services(self) -> io::Result<Services<Connections, Queries>> {
        self.0.into_services()
    }
}

/// The packets the filter stops.
#[derive(Debug)]
pub struct Denials {
    denials: moatvm_stack::Denials,
    counters: Arc<Mutex<Counters>>,
}

impl Denials {
    /// Waits for denials, at most `timeout`. An error means that there will be no more.
    pub fn next(&mut self, timeout: Duration) -> io::Result<Vec<Denial>> {
        let denials = self.denials.next(timeout);
        *guard(&self.counters) = self.denials.counters();
        denials
    }
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A VM that has everything but runs not yet.
#[derive(Debug)]
pub struct Prepared {
    kernel: PathBuf,
    spec: VmSpec,
    base: PathBuf,
    scratch: PathBuf,
    frames: UnixDatagram,
    process: NetworkProcess,
    counters: Arc<Mutex<Counters>>,
    /// The last, so that the files are removed when nothing uses them any more.
    files: Files,
}

impl Prepared {
    /// See [`Vm::name`].
    pub fn name(&self) -> String {
        self.files.name.clone()
    }

    /// Where the files of the VM are.
    pub fn dir(&self) -> &Path {
        &self.files.dir
    }

    /// Starts the VM. Returns when the guest begins to boot.
    pub fn boot(self) -> Result<Vm> {
        let what = || "start the VM".to_owned();
        let (console, output) = if self.spec.console {
            let (console, output) = Console::new().context(what)?;
            (Some(console), Some(output))
        } else {
            (None, None)
        };
        let machine = Machine::new(Hardware {
            kernel: self.kernel,
            command_line: self.spec.boot_args_macos(),
            cpus: self.spec.vcpus,
            memory: u64::from(self.spec.memory_mib) << 20,
            base: self.base,
            scratch: self.scratch,
            disks: self
                .spec
                .disks
                .into_iter()
                .map(|disk| (disk.path, disk.read_only))
                .collect(),
            frames: self.frames.into(),
            mac: GUEST_MAC.to_owned(),
            console: output,
        })
        .context(what)?;
        let watched = Arc::new(Watched {
            machine,
            state: Mutex::default(),
            ended: Condvar::new(),
        });
        watched.machine.start().context(what)?;
        let watcher = {
            let watched = Arc::clone(&watched);
            std::thread::spawn(move || watched.watch(self.process))
        };
        Ok(Vm {
            watched,
            watcher: Some(watcher),
            console,
            counters: self.counters,
            files: self.files,
        })
    }
}

/// The VM, and what is known about it.
struct Watched {
    machine: Machine,
    state: Mutex<State>,
    ended: Condvar,
}

#[derive(Default)]
struct State {
    /// The VM has ended, or was ended.
    ended: bool,
    /// Whoever has the VM drops it.
    dropped: bool,
}

impl Watched {
    /// Ends the VM as soon as something of it is missing. The network process ends with this function.
    fn watch(&self, mut process: NetworkProcess) {
        loop {
            if guard(&self.state).dropped {
                return;
            }
            // An error is as good as an end: nothing may go on that nobody can control.
            let gone = self.machine.has_ended().unwrap_or(true) || process.ended().unwrap_or(true);
            if gone {
                let _ = self.machine.stop();
                guard(&self.state).ended = true;
                self.ended.notify_all();
                return;
            }
            let state = guard(&self.state);
            // `ended` also wakes this up when the VM is dropped.
            let _ = self.ended.wait_timeout(state, WATCH);
        }
    }
}

/// A running VM. Dropping it ends the VM and removes everything it had.
pub struct Vm {
    watched: Arc<Watched>,
    watcher: Option<JoinHandle<()>>,
    console: Option<Console>,
    counters: Arc<Mutex<Counters>>,
    /// The last, so that the files are removed when nothing uses them any more.
    files: Files,
}

impl std::fmt::Debug for Vm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vm")
            .field("name", &self.files.name)
            .finish_non_exhaustive()
    }
}

impl Vm {
    /// What the VM is called on this machine. No other running VM has the same name.
    pub fn name(&self) -> String {
        self.files.name.clone()
    }

    /// Connects to a vsock port in the guest. Fails with [`io::ErrorKind::ConnectionRefused`] when nobody listens there,
    /// which is normal while the guest boots, and after two seconds when there is no answer.
    pub fn connect(&self, port: u32) -> io::Result<UnixStream> {
        if guard(&self.watched.state).ended {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the VM has ended"));
        }
        self.watched.machine.connect(port, CONNECT_TIMEOUT)
    }

    /// Ends the VM at once. What it had stays until it is dropped.
    ///
    /// **A guest that reboots does not end the VM:** macOS starts it again, tells nobody, and leaves the connections with
    /// it open, although nobody is at their other end any more. Whoever knows what runs in the guest has to notice.
    pub fn stop(&self) -> io::Result<()> {
        let stopped = self.watched.machine.stop();
        self.watched.ended.notify_all();
        stopped
    }

    /// Waits until the VM has ended, because the guest powered off or its network is gone. Returns whether it
    /// has when `timeout` is over; without one it waits as long as it takes.
    pub fn wait(&self, timeout: Option<Duration>) -> io::Result<bool> {
        let until = timeout.map(|timeout| Instant::now() + timeout);
        let mut state = guard(&self.watched.state);
        while !state.ended {
            let left = until.map_or(WATCH, |until| until.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                return Ok(false);
            }
            let waited = self.watched.ended.wait_timeout(state, left);
            state = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
        Ok(true)
    }

    /// How many packets the filter has stopped, as far as [`Denials::next`] has heard of it. That is a second behind.
    pub fn counters(&self) -> io::Result<Counters> {
        Ok(*guard(&self.counters))
    }

    /// The last 64 KiB of what came from the console, if [`VmSpec::console`] is on. The guest writes this, so it is not
    /// fit for a terminal as it is.
    pub fn console(&self) -> Vec<u8> {
        self.console.as_ref().map_or_else(Vec::new, Console::read)
    }

    /// Ends the VM at once and removes everything it had, like dropping it, but says when something goes wrong.
    pub fn kill(mut self) -> Result<()> {
        self.end().context(|| "end the VM".to_owned())?;
        self.files.remove()
    }

    fn end(&mut self) -> io::Result<()> {
        let stopped = self.watched.machine.stop();
        guard(&self.watched.state).dropped = true;
        self.watched.ended.notify_all();
        if let Some(watcher) = self.watcher.take() {
            let _ = watcher.join();
        }
        stopped
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.end();
    }
}

/// The end of what the guest writes to its console.
struct Console(Arc<Mutex<VecDeque<u8>>>);

impl Console {
    fn new() -> io::Result<(Self, OwnedFd)> {
        let (mut output, input) = io::pipe()?;
        let tail = Arc::new(Mutex::new(VecDeque::new()));
        let buffer = Arc::clone(&tail);
        std::thread::spawn(move || {
            let mut chunk = [0; 4096];
            while let Ok(length @ 1..) = output.read(&mut chunk) {
                let mut tail = guard(&buffer);
                tail.extend(&chunk[..length]);
                let excess = tail.len().saturating_sub(CONSOLE);
                tail.drain(..excess);
            }
        });
        Ok((Self(tail), input.into()))
    }

    fn read(&self) -> Vec<u8> {
        guard(&self.0).iter().copied().collect()
    }
}
