//! PID 1: sets the guest up, listens for the host, ends the VM.

use std::convert::Infallible;
use std::fs::{self, Permissions};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use moatvm_proto::PORT;
use nix::errno::Errno;
use nix::mount::{MsFlags, mount, umount};
use nix::sys::reboot::{RebootMode, reboot};
use nix::sys::resource::{Resource, setrlimit};
use nix::sys::signal::{Signal, kill};
use nix::sys::socket::{
    AddressFamily, Backlog, SockFlag, SockType, VsockAddr, accept4, bind, getpeername, listen, socket,
};
use nix::time::{ClockId, clock_gettime};
use nix::unistd::{Pid, chdir, chroot, sethostname, sync};

use crate::params::Params;
use crate::processes::Processes;
use crate::serve::Server;
use crate::{log, net};

/// Open files per process. The kernel's own limits (1,024 and 4,096) are too low for builds and file watchers.
const OPEN_FILES: (u64, u64) = (1 << 16, 1 << 20);
/// Memory maps per process, as the large distributions set it. The kernel's own limit is 65,530.
const MEMORY_MAPS: &str = "1048576";
/// Processes and threads of each user but root. With the kernel's own limit a fork bomb takes all of the memory; with
/// this one, root still gets something done: ending the agent and what it started.
const PROCESSES: u64 = 4096;
/// How long processes get to disappear after SIGKILL.
const KILLED: Duration = Duration::from_secs(1);

/// Runs as PID 1. It never returns: if the guest cannot be set up, or when the host asks for it, the VM ends.
pub fn run() -> ! {
    if process::id() != 1 {
        eprintln!("moat-init: runs only as PID 1 in a microVM");
        process::exit(1);
    }
    let Err(message) = start();
    log!("{message}");
    end()
}

/// Everything up to the first connection. Returns only if something failed.
fn start() -> Result<Infallible, String> {
    let started_us = since_boot_us();
    let params = read_params()?;
    make_root(params.scratch.as_deref())?;
    mount_all()?;
    make_scratch_dirs().map_err(|err| format!("/run, /tmp: {err}"))?;
    if let Err(err) = fs::write("/proc/sys/vm/max_map_count", MEMORY_MAPS) {
        log!("limit of memory maps: {err}");
    }
    if let Err(err) = setrlimit(Resource::RLIMIT_NOFILE, OPEN_FILES.0, OPEN_FILES.1) {
        log!("limit of open files: {}", err.desc());
    }
    if let Err(err) = setrlimit(Resource::RLIMIT_NPROC, PROCESSES, PROCESSES) {
        log!("limit of processes: {}", err.desc());
    }

    sethostname(&params.hostname).map_err(|err| format!("set the hostname: {}", err.desc()))?;
    net::configure(&params)?;
    write_etc(&params).map_err(|err| format!("/etc: {err}"))?;

    let processes = Processes::new().map_err(|err| format!("start the reaper: {err}"))?;
    let listener = listen_vsock().map_err(|err| format!("listen on vsock port {PORT}: {err}"))?;
    let server = Arc::new(Server {
        shutdown: Box::new({
            let processes = Arc::clone(&processes);
            move |grace| shut_down(&processes, grace)
        }),
        processes,
        hostname: params.hostname,
        started_us,
        ready_us: since_boot_us(),
    });
    log!(
        "ready after {} us, started at {started_us} us",
        server.ready_us - started_us
    );
    server.run(|| accept_host(&listener))
}

/// Reads the kernel's command line. `/proc` is mounted only for that, because the root is not the final one yet.
fn read_params() -> Result<Params, String> {
    // A root that cannot be written to has the directory already, because moatvm-rootfs adds it.
    let _ = fs::create_dir_all("/proc");
    mount(Some("proc"), "/proc", Some("proc"), MsFlags::empty(), None::<&str>)
        .map_err(|err| format!("mount /proc: {}", err.desc()))?;
    let cmdline = fs::read_to_string("/proc/cmdline").map_err(|err| format!("/proc/cmdline: {err}"));
    umount("/proc").map_err(|err| format!("unmount /proc: {}", err.desc()))?;
    Params::parse(&cmdline?)
}

/// Makes the root file system writable. With a `scratch` disk it becomes an overlay: what is read comes from the root
/// disk, which other VMs use as well and nobody can write to, and what is written goes to the scratch disk. The kernel
/// has mounted `/dev` already, so the disk is there.
fn make_root(scratch: Option<&str>) -> Result<(), String> {
    let none = None::<&str>;
    let Some(scratch) = scratch else {
        // The kernel mounts the root device read-only unless told otherwise.
        return mount(none, "/", none, MsFlags::MS_REMOUNT, none)
            .map_err(|err| format!("make / writable: {}", err.desc()));
    };
    let step = |what: &'static str| move |err: Errno| format!("{what}: {}", err.desc());
    // /run is a directory that is always there. What it is used for here is out of reach afterwards.
    mount(Some(scratch), "/run", Some("ext4"), MsFlags::empty(), none).map_err(step("mount the scratch disk"))?;
    for dir in ["/run/upper", "/run/work", "/run/root"] {
        fs::create_dir(dir).map_err(|err| format!("create {dir}: {err}"))?;
    }
    // Without redirect_dir, a directory of the image could not be renamed.
    let layers = "lowerdir=/,upperdir=/run/upper,workdir=/run/work,redirect_dir=on";
    mount(
        Some("overlay"),
        "/run/root",
        Some("overlay"),
        MsFlags::empty(),
        Some(layers),
    )
    .map_err(step("mount the overlay"))?;
    // pivot_root needs a place for the old root in the new one. Moving a mount over it does not.
    chdir("/run/root").map_err(step("enter the new root"))?;
    mount(Some("."), "/", none, MsFlags::MS_MOVE, none).map_err(step("move the new root"))?;
    chroot(".").map_err(step("change the root"))?;
    chdir("/").map_err(step("enter /"))
}

/// Mounts what programs expect to find, in this order, and creates missing mount points.
fn mount_all() -> Result<(), String> {
    let (nosuid, nodev, noexec) = (MsFlags::MS_NOSUID, MsFlags::MS_NODEV, MsFlags::MS_NOEXEC);
    let mounts = [
        ("proc", "/proc", nosuid | nodev | noexec, None),
        ("sysfs", "/sys", nosuid | nodev | noexec, None),
        ("devtmpfs", "/dev", nosuid, Some("mode=0755")),
        ("devpts", "/dev/pts", nosuid | noexec, Some("ptmxmode=0666,mode=0620")),
        ("tmpfs", "/dev/shm", nosuid | nodev, Some("mode=1777")),
    ];
    for (kind, target, flags, data) in mounts {
        fs::create_dir_all(target).map_err(|err| format!("create {target}: {err}"))?;
        match mount(Some(kind), target, Some(kind), flags, data) {
            Ok(()) => {}
            // The kernel mounts /dev by itself before it starts init.
            Err(Errno::EBUSY) if target == "/dev" => {}
            Err(err) => return Err(format!("mount {target}: {}", err.desc())),
        }
    }
    let links = [
        ("/proc/self/fd", "/dev/fd"),
        ("/proc/self/fd/0", "/dev/stdin"),
        ("/proc/self/fd/1", "/dev/stdout"),
        ("/proc/self/fd/2", "/dev/stderr"),
    ];
    for (target, link) in links {
        match symlink(target, link) {
            Err(err) if err.kind() != io::ErrorKind::AlreadyExists => return Err(format!("create {link}: {err}")),
            _ => {}
        }
    }
    // /dev/ptmx has to be the one that belongs to /dev/pts, or a terminal's two ends do not find each other.
    let _ = fs::remove_file("/dev/ptmx");
    symlink("pts/ptmx", "/dev/ptmx").map_err(|err| format!("create /dev/ptmx: {err}"))
}

/// Creates `/run` and `/tmp` if the image has none. They stay on the root disk, which is as short-lived as the VM: a
/// tmpfs would hide what the image has there, and take the memory from the agent.
fn make_scratch_dirs() -> io::Result<()> {
    for (path, mode) in [("/run", 0o755), ("/tmp", 0o1777)] {
        if !Path::new(path).is_dir() {
            fs::create_dir(path)?;
            fs::set_permissions(path, Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

fn write_etc(params: &Params) -> io::Result<()> {
    fs::create_dir_all("/etc")?;
    let files = [
        ("/etc/hostname", Some(format!("{}\n", params.hostname))),
        ("/etc/hosts", Some(params.hosts_file())),
        ("/etc/resolv.conf", params.resolv_conf()),
    ];
    for (path, content) in files {
        if let Some(content) = content {
            // In many images resolv.conf is a link to a file that does not exist here.
            match fs::remove_file(path) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
                _ => fs::write(path, content)?,
            }
        }
    }
    Ok(())
}

fn listen_vsock() -> io::Result<OwnedFd> {
    let listener = socket(AddressFamily::Vsock, SockType::Stream, SockFlag::SOCK_CLOEXEC, None)?;
    bind(listener.as_raw_fd(), &VsockAddr::new(nix::libc::VMADDR_CID_ANY, PORT))?;
    listen(&listener, Backlog::MAXCONN)?;
    Ok(listener)
}

/// The next connection from the host. Whoever else connects is a program in the guest, and is turned away.
fn accept_host(listener: &OwnedFd) -> io::Result<UnixStream> {
    loop {
        let stream = match accept4(listener, SockFlag::SOCK_CLOEXEC) {
            Err(Errno::EINTR | Errno::ECONNABORTED) => continue,
            result => result?,
        };
        let peer: VsockAddr = match getpeername(stream.as_raw_fd()) {
            // The host was faster than we and has closed it already.
            Err(Errno::ENOTCONN) => continue,
            result => result?,
        };
        if peer.cid() == nix::libc::VMADDR_CID_HOST {
            // Only the name says Unix: std has no type for vsock, and reads, writes and timeouts are the same.
            return Ok(UnixStream::from(stream));
        }
    }
}

/// Ends every process, first asking, then not, and then the VM.
fn shut_down(processes: &Processes, grace: Duration) {
    let everyone = Pid::from_raw(-1);
    for (signal, patience) in [(Signal::SIGTERM, grace), (Signal::SIGKILL, KILLED)] {
        let _ = kill(everyone, signal);
        if processes.wait_all_gone(patience) {
            break;
        }
    }
    end()
}

/// Ends the VM.
///
/// On x86_64 Firecracker exits when the guest reboots, with `reboot=k` on the kernel command line, and has nothing to
/// power off with. On aarch64 the hypervisor can do both, and Virtualization.framework starts a guest that reboots again.
fn end() -> ! {
    sync();
    let mode = if cfg!(target_arch = "aarch64") {
        RebootMode::RB_POWER_OFF
    } else {
        RebootMode::RB_AUTOBOOT
    };
    let Err(err) = reboot(mode);
    log!("end the VM: {}", err.desc());
    // PID 1 must not exit. The host kills the VM when it does not end by itself.
    loop {
        thread::park();
    }
}

fn since_boot_us() -> u64 {
    clock_gettime(ClockId::CLOCK_BOOTTIME).map_or(0, |time| {
        Duration::from(time).as_micros().try_into().unwrap_or(u64::MAX)
    })
}
