//! The privileged side. It believes nothing the other side says, and never reads what comes from a guest.

use std::fmt::Display;
use std::fs::{DirBuilder, File, TryLockError};
use std::io::{self, PipeWriter};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use moatvm_vm::{Disk, Error, Forgotten, Host, HostConfig, Kept, NewVm, Prepared, Result, Vm, VmSpec};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::sockopt::{Timeout, set_socket_timeout, socket_peercred};

use crate::wire::{Answer, Request};
use crate::{MAX_DISK, MAX_MEMORY_MIB, MAX_VCPUS, MAX_VMS};

/// How long the other side may take for its first request, and to take an answer.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// How long a session may go on after it was told to end. The unit gives `moat-vmd` 90 s.
const STOPPING: Duration = Duration::from_secs(75);
/// Smaller files are no images. The kernel's own files, whose content can depend on who reads them, say that they are
/// empty.
const MIN_DISK: u64 = 1 << 20;

/// What `moat-vmd` makes VMs with. None of it comes from the user.
#[derive(Clone, Debug)]
pub struct Config {
    pub host: HostConfig,
    /// The directory with the locks that count the VMs of each user. Only root may enter it.
    pub places: PathBuf,
}

/// How far the VM is.
enum State {
    None,
    Prepared(Prepared),
    Running(Vm),
}

/// Makes at most one VM for whoever is at the other end of `connection`, and ends it when the connection closes. When
/// there is something to read from `stop`, the session is told to end, and has a while for that.
///
/// `say` gets lines for the administrator.
pub fn serve(connection: OwnedFd, stop: impl AsFd, config: &Config, say: &dyn Fn(&str)) -> io::Result<()> {
    let user = socket_peercred(&connection)?.uid.as_raw();
    let say = |text: &dyn Display| say(&format!("user {user}: {text}"));
    set_socket_timeout(&connection, Timeout::Send, Some(PATIENCE))?;
    let tell = |answer: Answer, files: &[BorrowedFd<'_>]| match answer.send(&connection, files) {
        // The other side has gone. That is noticed below, like at any other time.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        sent => sent,
    };
    let failed = |e: &dyn Display| {
        say(e);
        tell(Answer::Failed(e.to_string()), &[])
    };

    // Dropped last: the place is free when everything else is gone.
    let _place = match place(&config.places, user) {
        Ok(place) => place,
        Err(e) => return failed(&e),
    };
    // Dropped after the VM: until then no other one gets the disk.
    let mut _kept: Option<Kept> = None;
    let mut state = State::None;
    // Closing it tells the session to end.
    let mut notice: Option<PipeWriter> = None;
    let mut stop = Some(stop.as_fd());
    let mut until = Some(Instant::now() + PATIENCE);
    loop {
        match wait(connection.as_fd(), stop, until)? {
            Ready::Message => {}
            Ready::Stop => {
                if matches!(state, State::None) {
                    return failed(&"moat-vmd is being stopped");
                }
                say(&"is told to end the session, because moat-vmd is being stopped");
                (stop, until) = (None, Some(Instant::now() + STOPPING));
                drop(notice.take());
                continue;
            }
            Ready::TimeOut if matches!(state, State::None) => return failed(&"moat-vmd has waited too long"),
            Ready::TimeOut => {
                say(&"has not ended the session in time");
                break;
            }
        }
        // Somebody who was still sending has gone in the middle of it, or sends what no version of Moat does.
        let Ok(Some((request, files))) = Request::receive(&connection) else {
            break;
        };
        let request = match request {
            Ok(request) => request,
            Err(e) => return failed(&e),
        };
        let done = |a, b, files: &[BorrowedFd<'_>]| tell(Answer::Done(a, b), files);
        // While something takes long, the other side has nothing to say. So if there is something, it has gone.
        let go_on = || match wait(connection.as_fd(), stop, Some(Instant::now()))? {
            Ready::TimeOut => Ok(()),
            Ready::Message => Err(io::Error::other("the session has ended")),
            Ready::Stop => Err(io::Error::other("moat-vmd is being stopped")),
        };
        state = match (request, state) {
            (
                Request::Prepare {
                    vcpus,
                    memory_mib,
                    session,
                    kept: number,
                },
                State::None,
            ) => {
                let made = spec(vcpus, memory_mib, session, files).and_then(|(mut spec, image, size)| {
                    let host = Host::open(config.host.clone())?;
                    for problem in host.problems() {
                        say(&format!("left by an earlier VM: {problem}"));
                    }
                    let kept = match number {
                        0 => None,
                        number => host.kept(user, number)?,
                    };
                    spec.disks.extend(kept.as_ref().map(|kept| Disk {
                        path: kept.path().to_owned(),
                        read_only: false,
                    }));
                    let vm = host.prepare(&spec, host.base(user, &image, size, &go_on)?)?;
                    Ok((vm, kept))
                });
                let (
                    NewVm {
                        vm,
                        sockets,
                        denials,
                        usage,
                    },
                    kept,
                ) = match made {
                    Ok(made) => made,
                    Err(e) => return failed(&e),
                };
                let (reader, writer) = io::pipe()?;
                notice = Some(writer);
                say(&format!("{} with {vcpus} CPUs and {memory_mib} MiB", vm.name()));
                let files = [
                    sockets.http.as_fd(),
                    sockets.https.as_fd(),
                    sockets.proxy.as_fd(),
                    sockets.dns_udp.as_fd(),
                    sockets.dns_tcp.as_fd(),
                    denials.as_fd(),
                    usage.cpu.as_fd(),
                    usage.memory.as_fd(),
                    reader.as_fd(),
                ];
                done(u64::from(kept.is_some()), 0, &files)?;
                _kept = kept;
                until = None;
                State::Prepared(vm)
            }
            (Request::Boot, State::Prepared(vm)) => match vm.boot() {
                Ok(vm) => {
                    done(0, 0, &[])?;
                    State::Running(vm)
                }
                Err(e) => return failed(&e),
            },
            (Request::Connect, State::Running(vm)) => {
                match vm.connect_device() {
                    Ok(device) => done(0, 0, &[device.as_fd()])?,
                    Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => tell(Answer::Refused, &[])?,
                    Err(e) => failed(&e)?,
                }
                State::Running(vm)
            }
            (Request::Counters, State::Running(vm)) => {
                match vm.counters() {
                    Ok(counters) => done(counters.denied, counters.spoofed, &[])?,
                    Err(e) => failed(&e)?,
                }
                State::Running(vm)
            }
            (Request::End, State::Running(vm)) => {
                return match vm.kill() {
                    Ok(()) => done(0, 0, &[]),
                    Err(e) => failed(&e),
                };
            }
            // What it removes is said by who asks, and by nothing in the request.
            (Request::Forget, State::None) if files.is_empty() => {
                return match Host::forget(&config.host.dir, user, &go_on) {
                    Ok(Forgotten { copies, freed }) => {
                        say(&format!("has removed the {copies} copies of images there were"));
                        done(copies, freed, &[])
                    }
                    Err(e) => failed(&e),
                };
            }
            (Request::ForgetKept, State::None) if files.is_empty() => {
                return match Host::forget_kept(&config.host.dir, user) {
                    Ok(removed) => {
                        say(&format!("has removed the {removed} sign-ins there were"));
                        done(removed, 0, &[])
                    }
                    Err(e) => failed(&e),
                };
            }
            _ => return failed(&"moat-vmd does not expect this request now"),
        };
    }
    if let State::Running(vm) = state
        && let Err(e) = vm.kill()
    {
        say(&e);
    }
    Ok(())
}

/// Checks what the user wants. Returns it with the image and its size.
fn spec(vcpus: u64, memory_mib: u64, session: u64, files: Vec<OwnedFd>) -> Result<(VmSpec, File, u64)> {
    let bad = |what: String| Err(Error::Invalid(what));
    let Ok(vcpus @ 1..=MAX_VCPUS) = u8::try_from(vcpus) else {
        return bad(format!("a VM has 1 to {MAX_VCPUS} CPUs"));
    };
    let Ok(memory_mib @ 128..=MAX_MEMORY_MIB) = u32::try_from(memory_mib) else {
        return bad(format!("a VM has 128 to {MAX_MEMORY_MIB} MiB of memory"));
    };
    if session >= 1 << 24 {
        return bad("the number of the session is too large".to_owned());
    }
    let Ok([image]) = <[OwnedFd; 1]>::try_from(files) else {
        return bad("a VM needs one image".to_owned());
    };
    let image = File::from(image);
    let metadata = image.metadata().map_err(|source| Error::Io {
        what: "look at the image".to_owned(),
        source,
    })?;
    let size = metadata.len();
    if !metadata.is_file() || !(MIN_DISK..=MAX_DISK).contains(&size) {
        return bad(format!("the image has to be a file of 1 MiB to {} GiB", MAX_DISK >> 30));
    }
    let spec = VmSpec {
        vcpus,
        memory_mib,
        hostname: format!("moat-{session:06x}"),
        ..VmSpec::default()
    };
    Ok((spec, image, size))
}

/// Takes one of the user's places for a VM, until the file is closed.
fn place(places: &Path, user: u32) -> io::Result<File> {
    let dir = places.join(user.to_string());
    DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    for number in 0..MAX_VMS {
        // Never removed: a lock on a file that is gone would lock nothing.
        let mut options = File::options();
        let options = options.write(true).create(true).truncate(false).mode(0o600);
        let lock = options.open(dir.join(number.to_string()))?;
        match lock.try_lock() {
            Ok(()) => return Ok(lock),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
    Err(io::Error::other(format!(
        "you have {MAX_VMS} VMs already, and that is the most for one user"
    )))
}

enum Ready {
    /// Or the connection was closed.
    Message,
    Stop,
    TimeOut,
}

fn wait(connection: BorrowedFd<'_>, stop: Option<BorrowedFd<'_>>, until: Option<Instant>) -> io::Result<Ready> {
    loop {
        let left = until.map(|until| until.saturating_duration_since(Instant::now()));
        let left = left.and_then(|left| Timespec::try_from(left).ok());
        let mut waiting = vec![PollFd::from_borrowed_fd(connection, PollFlags::IN)];
        waiting.extend(stop.map(|stop| PollFd::from_borrowed_fd(stop, PollFlags::IN)));
        match poll(&mut waiting, left.as_ref()) {
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
            Ok(0) => return Ok(Ready::TimeOut),
            Ok(_) if waiting[0].revents().is_empty() => return Ok(Ready::Stop),
            Ok(_) => return Ok(Ready::Message),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::mpsc::channel;
    use std::thread;

    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    use super::*;

    /// `moat-vmd` in a thread, without the parts and the rights to make a VM: every request has to be refused before.
    struct Service {
        connection: OwnedFd,
        stop: Option<PipeWriter>,
        _places: tempdir::Dir,
        thread: Option<thread::JoinHandle<Vec<String>>>,
    }

    /// A directory that is gone after the test.
    mod tempdir {
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU32, Ordering};

        pub struct Dir(pub PathBuf);

        impl Dir {
            pub fn new() -> Self {
                static COUNT: AtomicU32 = AtomicU32::new(0);
                let number = COUNT.fetch_add(1, Ordering::Relaxed);
                Self(std::env::temp_dir().join(format!("moat-vmd-{}-{number}", std::process::id())))
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    impl Service {
        fn new() -> Self {
            Self::with(tempdir::Dir::new())
        }

        fn with(places: tempdir::Dir) -> Self {
            let flags = SocketFlags::CLOEXEC;
            let (ours, theirs) =
                socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).expect("a pair of sockets");
            let (stopped, stop) = io::pipe().expect("a pipe");
            let missing = PathBuf::from("/nowhere");
            let config = Config {
                host: HostConfig {
                    dir: places.0.join("state"),
                    firecracker: missing.clone(),
                    jailer: missing.clone(),
                    kernel: missing.clone(),
                    mke2fs: missing,
                },
                places: places.0.join("places"),
            };
            let thread = thread::spawn(move || {
                let (said, lines) = channel();
                serve(theirs, stopped, &config, &|line| {
                    said.send(line.to_owned()).expect("say");
                })
                .expect("serve");
                lines.try_iter().collect()
            });
            Self {
                connection: ours,
                stop: Some(stop),
                _places: places,
                thread: Some(thread),
            }
        }

        /// The reason why it does not do what it was asked for. After that it has ended.
        fn refusal(&mut self) -> String {
            let (answer, files) = Answer::receive(&self.connection).expect("an answer");
            assert!(files.is_empty());
            let Answer::Failed(text) = answer else {
                panic!("{answer:?}")
            };
            let said = self.thread.take().expect("asked once").join().expect("it ends");
            assert_eq!(said.len(), 1, "{said:?}");
            assert!(said[0].ends_with(&text), "{said:?}");
            assert!(Answer::receive(&self.connection).is_err(), "it has more to say");
            text
        }
    }

    fn file(size: u64) -> File {
        let dir = tempdir::Dir::new();
        let file = File::create_new(&dir.0).expect("create");
        std::fs::remove_file(&dir.0).expect("remove");
        file.set_len(size).expect("set the size");
        file
    }

    #[test]
    fn what_goes_beyond_the_limits_is_refused() {
        let good = file(2 << 20);
        let null = File::open("/dev/null").expect("open");
        let dir = File::open("/").expect("open");
        let proc = File::open("/proc/self/maps").expect("open");
        let (small, large) = (file((1 << 20) - 1), file(MAX_DISK + 1));
        let (pipe, _writer) = io::pipe().expect("a pipe");
        for (what, [vcpus, memory_mib, session], files, want) in [
            ("no CPUs", [0, 256, 0], vec![good.as_fd()], "CPUs"),
            ("too many CPUs", [9, 256, 0], vec![good.as_fd()], "CPUs"),
            ("1 CPU in 8 bits", [257, 256, 0], vec![good.as_fd()], "CPUs"),
            ("no memory", [1, 0, 0], vec![good.as_fd()], "memory"),
            ("much memory", [1, 16385, 0], vec![good.as_fd()], "memory"),
            (
                "256 MiB in 32 bits",
                [1, (1 << 32) + 256, 0],
                vec![good.as_fd()],
                "memory",
            ),
            ("a long number", [1, 256, 1 << 24], vec![good.as_fd()], "session"),
            ("no image", [1, 256, 0], vec![], "one image"),
            ("two images", [1, 256, 0], vec![good.as_fd(); 2], "one image"),
            ("a device", [1, 256, 0], vec![null.as_fd()], "has to be a file"),
            ("a directory", [1, 256, 0], vec![dir.as_fd()], "has to be a file"),
            ("a pipe", [1, 256, 0], vec![pipe.as_fd()], "has to be a file"),
            (
                "a file of the kernel",
                [1, 256, 0],
                vec![proc.as_fd()],
                "has to be a file",
            ),
            ("a small file", [1, 256, 0], vec![small.as_fd()], "has to be a file"),
            ("a large file", [1, 256, 0], vec![large.as_fd()], "has to be a file"),
        ] {
            let mut service = Service::new();
            let request = Request::Prepare {
                vcpus,
                memory_mib,
                session,
                kept: 0,
            };
            request.send(&service.connection, &files).expect("send");
            let text = service.refusal();
            assert!(text.contains(want), "{what}: {text}");
        }

        // And with everything right, it is this machine that cannot do it.
        let mut service = Service::new();
        let request = Request::Prepare {
            vcpus: 8,
            memory_mib: 16384,
            session: 0xff_ffff,
            kept: u64::MAX,
        };
        request.send(&service.connection, &[good.as_fd()]).expect("send");
        let text = service.refusal();
        assert!(
            ["root", "KVM", "cgroup", "/nowhere", "x86_64"]
                .iter()
                .any(|part| text.contains(part)),
            "{text}"
        );
    }

    #[test]
    fn requests_have_an_order() {
        for request in [Request::Boot, Request::Connect, Request::Counters, Request::End] {
            let mut service = Service::new();
            request.send(&service.connection, &[]).expect("send");
            assert!(service.refusal().contains("does not expect"), "{request:?}");
        }
        let mut service = Service::new();
        rustix::io::write(&service.connection, b"GET / HTTP/1.1\r\n").expect("write");
        assert!(service.refusal().contains("does not know"));
    }

    /// What the copies are is tested with them, in `moatvm-vm`.
    #[test]
    fn copies_go_for_whoever_asks() {
        let dir = tempdir::Dir::new();
        let user = rustix::process::geteuid().as_raw();
        let bases = dir.0.join("state/bases");
        let [own, others] = [user, user + 1].map(|user| bases.join(user.to_string()).join("a-copy"));
        for copy in [&own, &others] {
            std::fs::create_dir_all(copy.parent().expect("a directory")).expect("create");
            std::fs::write(copy, vec![b'x'; 10_000]).expect("write");
        }
        let mut service = Service::with(dir);
        Request::Forget.send(&service.connection, &[]).expect("send");
        let (answer, files) = Answer::receive(&service.connection).expect("an answer");
        assert!(
            matches!(answer, Answer::Done(1, freed) if freed >= 10_000) && files.is_empty(),
            "{answer:?}"
        );
        // That was all: nothing comes after it on this connection.
        let said = service.thread.take().expect("a thread").join().expect("it ends");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(!own.exists() && others.exists());

        let mut service = Service::new();
        let null = File::open("/dev/null").expect("open");
        Request::Forget
            .send(&service.connection, &[null.as_fd()])
            .expect("send");
        assert!(service.refusal().contains("does not expect"), "with a file");
    }

    #[test]
    fn sign_ins_go_for_whoever_asks() {
        let dir = tempdir::Dir::new();
        let user = rustix::process::geteuid().as_raw();
        let kept = dir.0.join("state/kept");
        let [own, others] = [user, user + 1].map(|user| kept.join(user.to_string()).join("0000000000000001"));
        for disk in [&own, &others] {
            std::fs::create_dir_all(disk.parent().expect("a directory")).expect("create");
            std::fs::write(disk, "signed in").expect("write");
        }
        let mut service = Service::with(dir);
        Request::ForgetKept.send(&service.connection, &[]).expect("send");
        let (answer, files) = Answer::receive(&service.connection).expect("an answer");
        assert!(answer == Answer::Done(1, 0) && files.is_empty(), "{answer:?}");
        let said = service.thread.take().expect("a thread").join().expect("it ends");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(!own.exists() && others.exists());

        let mut service = Service::new();
        let null = File::open("/dev/null").expect("open");
        Request::ForgetKept
            .send(&service.connection, &[null.as_fd()])
            .expect("send");
        assert!(service.refusal().contains("does not expect"), "with a file");
    }

    #[test]
    fn nobody_waits_forever() {
        let start = Instant::now();
        assert!(Service::new().refusal().contains("too long"));
        assert!(start.elapsed() < 10 * PATIENCE);

        // Told to stop while there is no VM.
        let mut service = Service::new();
        service.stop.take().expect("a pipe").write_all(b"!").expect("write");
        assert!(service.refusal().contains("being stopped"));

        // The other side has gone.
        let mut service = Service::new();
        let thread = service.thread.take().expect("a thread");
        drop(service);
        assert_eq!(thread.join().expect("it ends"), [""; 0]);

        // The other side has asked for something and has gone without waiting for the answer. That is not a failure.
        let mut service = Service::new();
        Request::Boot.send(&service.connection, &[]).expect("send");
        let thread = service.thread.take().expect("a thread");
        drop(service);
        assert_eq!(thread.join().expect("it ends").len(), 1);
    }

    #[test]
    fn places_are_counted_for_each_user() {
        let dir = tempdir::Dir::new();
        let places = dir.0.join("places");
        let mut taken: Vec<_> = (0..MAX_VMS).map(|_| place(&places, 1000).expect("a place")).collect();
        let error = place(&places, 1000).expect_err("one too many").to_string();
        assert!(error.contains("8 VMs"), "{error}");
        place(&places, 1001).expect("somebody else has places");
        taken.remove(3);
        let again = place(&places, 1000).expect("a free place");
        assert!(place(&places, 1000).is_err());
        drop(again);
        let mode = std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(&places).expect("metadata"));
        assert_eq!(mode & 0o777, 0o700, "others could hold the locks");
    }

    #[test]
    fn a_user_without_a_place_is_told() {
        let dir = tempdir::Dir::new();
        let user = rustix::process::geteuid().as_raw();
        let _taken: Vec<_> = (0..MAX_VMS)
            .map(|_| place(&dir.0.join("places"), user).expect("a place"))
            .collect();
        let mut service = Service::with(dir);
        // It can be gone already, without having read this.
        let _ = Request::Boot.send(&service.connection, &[]);
        assert!(service.refusal().contains("8 VMs"));
    }
}
