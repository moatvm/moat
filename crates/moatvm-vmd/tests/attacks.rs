//! The installed `moat-vmd`, and a user who wants more from it than a VM. They need KVM, `make dist` and `make install`,
//! and run as a member of the group moat without root: `make test-vmd`.
//!
//! What it refuses before it does anything is tested without all of that, in `server.rs`. These tests know the messages
//! from `docs/vmd.md` and send them on their own, because an attacker would.

#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]
#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::io::{self, IoSlice, Read, Write};
use std::mem::MaybeUninit;
use std::net::UdpSocket;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use moatvm_vmd::client::{self, NewVm, Size};
use moatvm_vmd::{Forgotten, MAX_VMS, SOCKET};
use rustix::net::{
    AddressFamily, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags,
    SocketType, connect, recv, sendmsg, socket_with,
};

const SMALL: Size = Size {
    vcpus: 1,
    memory_mib: 128,
};
const PREPARE: [u64; 6] = [4, 1, 1, 128, 0, 0];

/// Enough for a VM that is never booted.
fn image() -> File {
    let path = std::env::temp_dir().join(format!("moat-vmd-image-{}", std::process::id()));
    let file = File::create(&path).expect("create");
    file.set_len(2 << 20).expect("set the size");
    let file = File::open(&path).expect("open");
    fs::remove_file(&path).expect("remove");
    file
}

fn vm() -> moatvm_vm::Result<NewVm> {
    vm_with(None)
}

/// A VM with the disk that has this number.
fn vm_with(kept: Option<u64>) -> moatvm_vm::Result<NewVm> {
    client::prepare(Path::new(SOCKET), SMALL, 0, &image(), kept)
}

/// The VMs there are, by their network namespaces and cgroups.
fn vms() -> Vec<PathBuf> {
    ["/run/netns", "/sys/fs/cgroup/moat"]
        .iter()
        .flat_map(|dir| fs::read_dir(dir).into_iter().flatten().flatten())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("moat-"))
        .map(|entry| entry.path())
        .collect()
}

fn wait_until(what: &str, limit: u64, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(limit), "{what}: {:?}", vms());
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn dial() -> io::Result<OwnedFd> {
    let socket = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
    connect(&socket, &SocketAddrUnix::new(SOCKET)?)?;
    rustix::net::sockopt::set_socket_timeout(
        &socket,
        rustix::net::sockopt::Timeout::Recv,
        Some(Duration::from_secs(30)),
    )?;
    Ok(socket)
}

fn send(to: &OwnedFd, message: &[u8], file: &File, copies: usize) -> io::Result<()> {
    let files = vec![file.as_fd(); copies];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(250))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if copies > 0 {
        assert!(control.push(SendAncillaryMessage::ScmRights(&files)));
    }
    sendmsg(to, &[IoSlice::new(message)], &mut control, SendFlags::NOSIGNAL)?;
    Ok(())
}

fn bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

/// The first number of the answer and the text after the third, or `None` if the connection was closed.
fn answer(from: &OwnedFd) -> Option<(u64, String)> {
    let mut buf = [0; 4096];
    let length = match recv(from, &mut buf[..], RecvFlags::empty()) {
        Err(rustix::io::Errno::CONNRESET) => recv(from, &mut buf[..], RecvFlags::empty()).ok()?.0,
        other => other.expect("an answer in time").0,
    };
    let (head, text) = buf[..length].split_at_checked(24)?;
    let status = u64::from_ne_bytes(head[..8].try_into().expect("8 bytes"));
    Some((status, String::from_utf8_lossy(text).into_owned()))
}

#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn only_members_get_in_and_see_nothing() {
    assert!(!rustix::process::geteuid().is_root(), "run this as a user");
    let socket = fs::metadata(SOCKET).expect("the service is installed");
    assert!(socket.file_type().is_socket());
    assert_eq!((socket.uid(), socket.mode() & 0o777), (0, 0o660));
    assert_ne!(socket.gid(), 0);
    for dir in ["/var/lib/moat-vmd", "/run/moat"] {
        let error = fs::read_dir(dir).expect_err(dir);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{dir}");
    }
}

/// The unit has taken from the program what it does not need.
#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn the_service_is_in_its_sandbox() {
    let _vm = vm().expect("a VM");
    let process = fs::read_dir("/proc")
        .expect("/proc")
        .flatten()
        .map(|entry| entry.path())
        .find(|dir| fs::read_to_string(dir.join("comm")).is_ok_and(|name| name == "moat-vmd\n"))
        .expect("moat-vmd runs");
    let status = fs::read_to_string(process.join("status")).expect("its status");
    let field = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        line.expect(name).trim().to_owned()
    };
    assert_eq!((field("Seccomp:"), field("NoNewPrivs:")), ("2".into(), "1".into()));
    let bounds = u64::from_str_radix(&field("CapBnd:"), 16).expect("a mask");
    // CAP_SYS_MODULE, CAP_SYS_RAWIO, CAP_SYS_PTRACE, CAP_SYS_BOOT, CAP_NET_RAW, CAP_BPF.
    for capability in [16, 17, 19, 22, 13, 39] {
        assert_eq!(bounds & (1 << capability), 0, "capability {capability}");
    }
}

/// Random messages with random files. After that it still makes VMs, and has not left any.
#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn noise_does_no_harm() {
    let mut random = File::open("/dev/urandom").expect("open");
    let mut byte = || {
        let mut byte = [0];
        random.read_exact(&mut byte).expect("read");
        usize::from(byte[0])
    };
    let (image, null) = (image(), File::open("/dev/null").expect("open"));
    let start = Instant::now();
    let mut connections = 0;
    while start.elapsed() < Duration::from_secs(15) {
        let Ok(socket) = dial() else { continue };
        connections += 1;
        for _ in 0..1 + byte() % 5 {
            let mut words = [4, byte() as u64 % 9, byte() as u64 % 10, 128, 0, byte() as u64 % 3];
            words[byte() % 6] ^= if byte() % 4 == 0 { 1 << (byte() % 64) } else { 0 };
            let mut message = bytes(&words);
            message.resize([48, 48, 48, 0, 1, 47, 49, 5000][byte() % 8], 0xff);
            let copies = [0, 1, 1, 1, 2, 7, 8, 250][byte() % 8];
            let file = if byte() % 4 == 0 { &null } else { &image };
            // It may have closed the connection already.
            if send(&socket, &message, file, copies).is_err() {
                break;
            }
        }
    }
    eprintln!("{connections} connections");
    wait_until("VMs of nobody", 20, || vms().is_empty());
    wait_until("no VM any more", 20, || vm().is_ok());
    client::forget_kept(Path::new(SOCKET)).expect("remove the disks it has asked for");
}

#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn a_connection_is_one_vm() {
    let image = image();
    for (what, then) in [
        ("another VM", PREPARE),
        ("a connection before it runs", [4, 3, 0, 0, 0, 0]),
        ("its copies away", [4, 6, 0, 0, 0, 0]),
        ("its sign-ins away", [4, 7, 0, 0, 0, 0]),
        ("another version", [1, 2, 0, 0, 0, 0]),
    ] {
        let socket = dial().expect("connect");
        send(&socket, &bytes(&PREPARE), &image, 1).expect("send");
        assert_eq!(answer(&socket).expect("an answer").0, 0, "{what}");
        assert_eq!(vms().len(), 2, "a namespace and a cgroup");
        send(&socket, &bytes(&then), &image, 1).expect("send");
        assert_eq!(answer(&socket).expect("an answer").0, 1, "{what}");
        assert_eq!(answer(&socket), None, "{what}: it goes on");
        wait_until(what, 10, || vms().is_empty());
    }
}

#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn a_user_gets_so_many_vms() {
    let mut all: Vec<_> = (0..MAX_VMS).map(|_| vm().expect("a VM")).collect();
    let error = vm().expect_err("one too many").to_string();
    assert!(error.contains("8 VMs"), "{error}");
    all.pop();
    wait_until("no room again", 10, || vm().is_ok());
    drop(all);
    wait_until("VMs without a connection", 10, || vms().is_empty());

    // Who says nothing takes places, but not for long.
    let silent: Vec<_> = (0..MAX_VMS).map(|_| dial().expect("connect")).collect();
    std::thread::sleep(Duration::from_secs(1));
    vm().expect_err("they are all taken");
    let start = Instant::now();
    wait_until("no room again", 20, || vm().is_ok());
    assert!(start.elapsed() > Duration::from_secs(5), "{:?}", start.elapsed());
    drop(silent);
    wait_until("VMs of nobody", 10, || vms().is_empty());
}

/// Has a socket of a VM's network as its standard input, and the address of a socket of this machine as its argument.
const WITH_A_SOCKET: &str = r#"
import ctypes, fcntl, os, socket, sys
def attempt(name, f):
    try: f(); print(name, "works")
    except OSError as e: print(name, "fails")
s = socket.socket(fileno=0)
port = int(sys.argv[1])
libc = ctypes.CDLL(None, use_errno=True)
def enter():
    if libc.setns(0, 0): raise OSError(ctypes.get_errno(), "setns")
attempt("enter its namespace", enter)
attempt("get its namespace", lambda: fcntl.ioctl(0, 0x894C))
for address in ["127.0.0.1", "198.18.0.1"] + sys.argv[2:]:
    # The kernel may take it. What counts is whether it arrives.
    try: s.sendto(b"out", (address, port))
    except OSError: pass
attempt("another device", lambda: s.setsockopt(socket.SOL_SOCKET, 25, b"lo\0"))
for address in ["127.0.0.1"] + sys.argv[2:]:
    try: s.sendto(b"out", (address, port))
    except OSError: pass
"#;

/// Whoever has the sockets of a VM's network gets no further with them than the VM does.
#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn the_sockets_lead_nowhere() {
    let new = vm().expect("a VM");
    let trap = UdpSocket::bind("0.0.0.0:0").expect("bind");
    trap.set_read_timeout(Some(Duration::from_secs(1))).expect("timeout");
    let port = trap.local_addr().expect("address").port();
    // The address this machine uses for others. Nothing is sent for that.
    let own = UdpSocket::bind("0.0.0.0:0").expect("bind");
    own.connect("192.0.2.1:9").expect("a route");
    let address = own.local_addr().expect("address").ip().to_string();

    let output = Command::new("python3")
        .args(["-c", WITH_A_SOCKET, &port.to_string(), &address])
        .stdin(Stdio::from(OwnedFd::from(new.sockets.dns_udp)))
        .output()
        .expect("python3");
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "{output:?}");
    assert!(
        said.contains("enter its namespace fails") && said.contains("get its namespace fails"),
        "{said}"
    );
    let mut buf = [0; 10];
    assert!(trap.recv_from(&mut buf).is_err(), "a packet arrived on this machine");
    // The trap works.
    own.send_to(b"in", (address.as_str(), port)).expect("send");
    trap.recv_from(&mut buf).expect("a packet");
}

/// Whoever has the files in which the kernel counts can read them and nothing else, and only as long as the VM is there.
#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn the_counters_are_only_for_reading() {
    let new = vm().expect("a VM");
    new.usage.read().expect("a VM that has not started");
    let vm = new.vm.boot().expect("boot");
    let first = new.usage.read().expect("read");
    for file in [&new.usage.cpu, &new.usage.memory] {
        let again = format!("/proc/self/fd/{}", file.as_raw_fd());
        (&mut &*file).write_all(b"0").expect_err("a file for reading");
        file.set_permissions(fs::Permissions::from_mode(0o666))
            .expect_err("it is root's");
        let error = File::options().write(true).open(again).expect_err("open it once more");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
    // The way from the file to the directory it is in, and to other VMs.
    let up = rustix::fs::openat(
        &new.usage.cpu,
        "..",
        rustix::fs::OFlags::PATH,
        rustix::fs::Mode::empty(),
    );
    assert_eq!(up.expect_err("not a directory"), rustix::io::Errno::NOTDIR);
    assert!(new.usage.read().expect("read").cpu >= first.cpu);
    vm.kill().expect("end the VM");
    new.usage.read().expect_err("the VM is gone");
    // The next one has the same name on this machine.
    let _next = self::vm().expect("a VM");
    new.usage.read().expect_err("these are not its files");
}

/// Copies go while VMs start and run, and none of them notices.
#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn copies_go_while_vms_start_and_run() {
    let forget = || client::forget(Path::new(SOCKET)).expect("forget");
    forget();
    assert_eq!(forget(), Forgotten::default());
    // With something in it, so that the copy takes space.
    let path = std::env::temp_dir().join(format!("moat-vmd-full-{}", std::process::id()));
    fs::write(&path, vec![b'x'; 2 << 20]).expect("write");
    let image = File::open(&path).expect("open");
    fs::remove_file(&path).expect("remove");
    let vm = || client::prepare(Path::new(SOCKET), SMALL, 0, &image, None).expect("a VM");

    let runs = vm().vm.boot().expect("boot");
    let gone = forget();
    // The VM still has it.
    assert_eq!((gone.copies, gone.freed), (1, 0));
    runs.counters().expect("it does not notice");
    runs.kill().expect("end the VM");
    drop(vm());
    wait_until("VMs without a connection", 10, || vms().is_empty());
    let gone = forget();
    assert!(gone.copies == 1 && gone.freed >= 2 << 20, "{gone:?}");

    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let forgets = s.spawn(|| {
            let mut copies = 0;
            while !done.load(Ordering::Relaxed) {
                copies += forget().copies;
            }
            copies
        });
        for _ in 0..20 {
            vm().vm.boot().expect("boot").kill().expect("end the VM");
        }
        done.store(true, Ordering::Relaxed);
        assert!(forgets.join().expect("no panic") > 0);
    });
    wait_until("VMs without a connection", 10, || vms().is_empty());

    nobody_else(6);
}

/// Nobody can ask for anything together with a request that only removes something, and not for somebody else.
fn nobody_else(operation: u64) {
    for (what, user, files) in [("another user", 1, 0), ("a file", 0, 1)] {
        let socket = dial().expect("connect");
        send(&socket, &bytes(&[4, operation, user, 0, 0, 0]), &image(), files).expect("send");
        assert_eq!(answer(&socket).expect("an answer").0, 1, "{what}");
        assert_eq!(answer(&socket), None, "{what}: it goes on");
    }
}

/// The disk with a sign-in is for one VM at a time, and nobody gets at it but through one.
#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn a_sign_in_is_for_one_vm_at_a_time() {
    let forget = || client::forget_kept(Path::new(SOCKET)).expect("forget");
    forget();
    assert_eq!(forget(), 0);
    let first = vm_with(Some(1)).expect("a VM");
    assert!(first.kept);
    let without = vm_with(Some(1)).expect("a VM without it");
    assert!(!without.kept, "two VMs write to one disk");
    assert!(vm_with(Some(u64::MAX)).expect("a VM with another one").kept);
    assert!(!vm().expect("a VM that asks for none").kept);
    let runs = first.vm.boot().expect("boot");
    assert!(!vm_with(Some(1)).expect("a VM without it").kept);
    runs.kill().expect("end the VM");
    let again = vm_with(Some(1)).expect("a VM");
    assert!(again.kept, "it is free again");

    assert_eq!(forget(), 2);
    let runs = again.vm.boot().expect("it still has its disk");
    assert!(vm_with(Some(1)).expect("a VM with a new one").kept);
    runs.kill().expect("end the VM");
    drop(without);
    assert_eq!(forget(), 1);
    wait_until("VMs without a connection", 10, || vms().is_empty());
    nobody_else(7);
}

/// Whoever asks for many takes no more room than for as many as there may be.
#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn a_user_has_so_many_sign_ins() {
    let forget = || client::forget_kept(Path::new(SOCKET)).expect("forget");
    forget();
    for number in 1..=70 {
        assert!(vm_with(Some(number)).expect("a VM").kept);
    }
    assert_eq!(forget(), 64);
    wait_until("VMs without a connection", 10, || vms().is_empty());
}

/// Neither a VM that is told to end nor one whose user is killed leaves anything, booted or not.
#[test]
#[ignore = "needs KVM, make dist and make install: make test-vmd"]
fn nothing_is_left_of_a_vm() {
    let NewVm { vm: prepared, .. } = vm().expect("a VM");
    let vm = prepared.boot().expect("boot");
    // There is no init in this image, so the guest ends at once. Until then and after it, nobody listens.
    let error = vm.connect(1024).expect_err("nobody listens");
    assert!(
        [io::ErrorKind::ConnectionRefused, io::ErrorKind::TimedOut].contains(&error.kind()),
        "{error}"
    );
    vm.counters().expect("counters");
    vm.kill().expect("end the VM");
    assert_eq!(vms(), [""; 0].map(PathBuf::from), "it says so only when all is gone");

    for boot in ["", "boot"] {
        let mut other = Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", "--ignored", "--nocapture", "user_who_is_killed"])
            .env("MOAT_TEST_BOOT", boot)
            .stdout(Stdio::null())
            .spawn()
            .expect("start");
        wait_until("a VM of the other process", 20, || vms().len() == 2);
        std::thread::sleep(Duration::from_millis(300));
        other.kill().expect("kill");
        other.wait().expect("wait");
        wait_until("a VM of a dead user", 10, || vms().is_empty());
    }
}

#[test]
#[ignore = "not a test, but a process for one"]
fn user_who_is_killed() {
    let Some(boot) = std::env::var_os("MOAT_TEST_BOOT") else {
        return;
    };
    let NewVm { vm: prepared, .. } = vm().expect("a VM");
    let wait = || std::thread::sleep(Duration::from_secs(60));
    if boot.is_empty() {
        wait();
        drop(prepared);
    } else {
        let vm = prepared.boot().expect("boot");
        wait();
        drop(vm);
    }
}
