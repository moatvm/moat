//! The host's client against the guest's server, over socket pairs instead of vsock and without a VM.
//!
//! What needs to be PID 1 (mounts, network, vsock, the end of the VM) is tested in `microvm.rs`.
#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]
#![cfg(target_os = "linux")]

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use moatvm_init::processes::Processes;
use moatvm_init::serve::Server;
use moatvm_proto::frame::{self, Kind};
use moatvm_proto::host::{Completed, Dial, Event, Guest, Limits, Output, Process};
use moatvm_proto::{Error, Exec, Exit, Request, WinSize};
use nix::sys::prctl;
use nix::sys::socket::setsockopt;
use nix::sys::socket::sockopt::SndBuf;
use nix::unistd::{getegid, geteuid};

const LIMITS: Limits = Limits {
    bytes: 1 << 20,
    time: Duration::from_secs(20),
};
const OK: Exit = Exit { code: 0, signal: None };

struct Shared {
    dir: PathBuf,
    /// Takes the guest's end of a new connection.
    connections: Mutex<Sender<UnixStream>>,
    shutdowns: Mutex<Receiver<Duration>>,
}

/// One server for all tests: it collects every child of this process.
static SHARED: LazyLock<Shared> = LazyLock::new(|| {
    // As for PID 1, orphans end up here.
    prctl::set_child_subreaper(true).expect("subreaper");
    // In the target directory, and always the same one: nothing piles up.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("moat-init-guest");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    let (connections, accept) = mpsc::channel();
    let (sender, shutdowns): (Sender<Duration>, _) = mpsc::channel();
    let sender = Mutex::new(sender);
    let server = Arc::new(Server {
        processes: Processes::new().expect("reaper"),
        hostname: "vm".to_owned(),
        started_us: 1,
        ready_us: 2,
        shutdown: Box::new(move |grace| sender.lock().expect("lock").send(grace).expect("send")),
    });
    thread::spawn(move || server.run(|| accept.recv().map_err(io::Error::other)));
    Shared {
        dir,
        connections: Mutex::new(connections),
        shutdowns: Mutex::new(shutdowns),
    }
});

fn connect() -> UnixStream {
    let (host, guest) = UnixStream::pair().expect("pair");
    SHARED.connections.lock().expect("lock").send(guest).expect("send");
    host
}

fn guest() -> Guest<impl Dial> {
    Guest::new(|_| Ok(connect()))
}

/// A guest whose connections hold little, so that it notices at once when the host reads slowly.
fn guest_with_small_buffers() -> Guest<impl Dial> {
    Guest::new(|_| {
        let (host, guest) = UnixStream::pair()?;
        setsockopt(&guest, SndBuf, &4096)?;
        SHARED.connections.lock().expect("lock").send(guest).expect("send");
        Ok(host)
    })
}

fn sh(script: &str) -> Exec {
    Exec {
        args: ["sh", "-c", script].map(str::to_owned).to_vec(),
        user: format!("{}:{}", geteuid(), getegid()),
        ..Exec::default()
    }
}

fn run(exec: &Exec) -> Completed {
    guest().run(exec, LIMITS).expect("run")
}

/// Reads output until `text` was in it.
fn read_until(output: &mut Output, text: &str) -> String {
    let mut seen = String::new();
    while !seen.contains(text) {
        match output.next() {
            Ok(Event::Stdout(bytes) | Event::Stderr(bytes)) => seen += &String::from_utf8_lossy(&bytes),
            other => panic!("waiting for {text:?}: {other:?} after {seen:?}"),
        }
    }
    seen
}

/// Reads the rest of the output and returns it with the exit.
fn finish(output: &mut Output) -> (String, Exit) {
    let mut seen = String::new();
    loop {
        match output.next().expect("output") {
            Event::Stdout(bytes) | Event::Stderr(bytes) => seen += &String::from_utf8_lossy(&bytes),
            Event::Exit(exit) => return (seen, exit),
        }
    }
}

fn eventually(what: &str, condition: impl Fn() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < Duration::from_secs(10), "{what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// The state letter and the parent of a process, or `None` if it is gone.
fn stat(pid: &str) -> Option<(char, u32)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let mut fields = stat[stat.rfind(')')? + 1..].split_whitespace();
    Some((fields.next()?.chars().next()?, fields.next()?.parse().ok()?))
}

#[test]
fn hello() {
    let times = guest().wait_ready(Duration::from_secs(5)).expect("ready");
    assert_eq!((times.started_us, times.ready_us), (1, 2));
}

#[test]
fn output_and_exit() {
    let failed = |code, signal| Exit { code, signal };
    for (script, exit, stdout, stderr) in [
        ("echo out; echo err >&2", OK, "out\n", "err\n"),
        ("exit 3", failed(3, None), "", ""),
        ("kill -9 $$", failed(137, Some(9)), "", ""),
        // A real-time signal, which nix has no name for.
        ("kill -40 $$", failed(168, Some(40)), "", ""),
        ("pwd; echo $HOSTNAME", OK, "/\nvm\n", ""),
        ("cat", OK, "", ""),
    ] {
        let got = run(&sh(script));
        assert_eq!(got.exit, exit, "{script}");
        assert_eq!(String::from_utf8_lossy(&got.stdout), stdout, "{script}");
        assert_eq!(String::from_utf8_lossy(&got.stderr), stderr, "{script}");
    }
}

#[test]
fn environment_and_directory() {
    let mut exec = sh("env; pwd");
    exec.env = [("A", "1 2"), ("HOME", "/h")]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();
    exec.cwd = "/usr".to_owned();
    let out = String::from_utf8(run(&exec).stdout).expect("UTF-8");
    for line in ["A=1 2", "HOME=/h", "HOSTNAME=vm", "/usr"] {
        assert!(out.lines().any(|got| got == line), "{line} in {out}");
    }
    // Nothing of the environment of init.
    assert!(!out.contains("CARGO"), "{out}");
}

#[test]
fn another_user() {
    let mut exec = sh("id -u; id -g; id -G; echo x >/dev/stdout; ulimit -c >/dev/null");
    exec.user = "4242:4243".to_owned();
    let result = guest().run(&exec, LIMITS);
    if geteuid().is_root() {
        let got = result.expect("run");
        assert_eq!(String::from_utf8_lossy(&got.stdout), "4242\n4243\n4243\nx\n");
        assert_eq!(got.exit, OK);
    } else {
        let err = result.expect_err("needs root");
        assert_eq!(err.to_string(), "guest: only root can run a program as uid 4242");
    }
}

#[test]
fn programs_that_do_not_start() {
    let text = SHARED.dir.join("not-a-program");
    fs::write(&text, "#!/no/such/interpreter\n").expect("write");
    fs::set_permissions(&text, fs::Permissions::from_mode(0o755)).expect("chmod");
    let text = text.to_str().expect("UTF-8");
    let broken = |change: &dyn Fn(&mut Exec)| {
        let mut exec = sh("true");
        change(&mut exec);
        guest()
            .exec(&exec)
            .map(|process| process.id)
            .expect_err("does not start")
            .to_string()
    };
    for (err, want) in [
        (broken(&|exec| exec.args.clear()), "no program given"),
        (
            broken(&|exec| exec.args[0] = "no-such-program".into()),
            "not found in PATH",
        ),
        (
            broken(&|exec| exec.args[0] = text.to_owned()),
            "No such file or directory",
        ),
        (broken(&|exec| exec.user = "no-such-user".into()), "no user"),
        (broken(&|exec| exec.cwd = "/no/such/dir".into()), "does not exist"),
    ] {
        assert!(err.contains(want), "{err}");
    }
}

#[test]
fn starting_many_at_once() {
    // A start that fails must not disturb the others, nor lose the child that std waits for.
    let text = SHARED.dir.join("still-not-a-program");
    fs::write(&text, "#!/no/such/interpreter\n").expect("write");
    fs::set_permissions(&text, fs::Permissions::from_mode(0o755)).expect("chmod");
    thread::scope(|scope| {
        for thread in 0..8 {
            let text = &text;
            scope.spawn(move || {
                for i in 0..25 {
                    let mut exec = sh(&format!("exit {i}"));
                    assert_eq!(run(&exec).exit.code, i, "thread {thread}");
                    exec.args = vec![text.to_str().expect("UTF-8").to_owned()];
                    guest()
                        .exec(&exec)
                        .map(|process| process.id)
                        .expect_err("not a program");
                }
            });
        }
    });
}

#[test]
fn input_reaches_the_program() {
    let Process {
        mut output, mut stdin, ..
    } = guest().exec(&sh("cat")).expect("exec");
    let input: Vec<u8> = (0..3_000_000_u32).map(|i| (i % 251) as u8).collect();
    let expected = input.clone();
    let writer = thread::spawn(move || {
        stdin.write_all(&input).expect("write");
        stdin.close().expect("close");
    });
    let mut got = Vec::new();
    let exit = loop {
        match output.next().expect("output") {
            Event::Stdout(bytes) => got.extend(bytes),
            Event::Stderr(bytes) => panic!("{}", String::from_utf8_lossy(&bytes)),
            Event::Exit(exit) => break exit,
        }
    };
    writer.join().expect("writer");
    assert_eq!(exit, OK);
    assert!(got == expected, "{} bytes came back", got.len());
}

#[test]
fn a_program_may_close_its_input() {
    let Process {
        mut output, mut stdin, ..
    } = guest().exec(&sh("exec <&-; echo closed; sleep 0.3")).expect("exec");
    read_until(&mut output, "closed");
    // More than the window: the guest has to take it although nobody reads it.
    let writer = thread::spawn(move || stdin.write_all(&[0; 1_000_000]));
    assert_eq!(finish(&mut output).1, OK);
    writer.join().expect("no panic").expect("write");
}

/// Starts a program that never reads and fills its input until writing blocks.
fn with_blocked_input(script: &str) -> (u64, Output) {
    let Process {
        id,
        mut output,
        mut stdin,
    } = guest().exec(&sh(script)).expect("exec");
    read_until(&mut output, "ready");
    thread::spawn(move || while stdin.write_all(&[b'x'; 4096]).is_ok() {});
    thread::sleep(Duration::from_millis(200));
    (id, output)
}

#[test]
fn signals_overtake_blocked_input() {
    let (id, mut output) =
        with_blocked_input("trap 'echo stopped; exit 5' TERM; echo ready; while :; do sleep 0.02; done");
    guest().signal(id, 15).expect("signal");
    let (rest, exit) = finish(&mut output);
    assert!(rest.contains("stopped"), "{rest}");
    assert_eq!(exit.code, 5);
    let err = guest().signal(id, 15).expect_err("ended");
    assert_eq!(err.to_string(), "guest: the program has ended");
}

#[test]
fn a_lost_connection_kills_the_program() {
    // With idle and with blocked input, and with the child of a shell.
    for blocked in [false, true] {
        let script = "sleep 1000 & echo $$ $! ready; wait";
        let (pids, output) = if blocked {
            let marker = SHARED.dir.join("pids");
            let script = format!("sleep 1000 & echo $$ $! >{}; echo ready; wait", marker.display());
            let (_, output) = with_blocked_input(&script);
            (fs::read_to_string(marker).expect("pids"), output)
        } else {
            let mut process = guest().exec(&sh(script)).expect("exec");
            let pids = read_until(&mut process.output, "ready");
            (pids.replace("ready", ""), process.output)
        };
        let pids: Vec<_> = pids.split_whitespace().collect();
        assert_eq!(pids.len(), 2);
        assert!(pids.iter().all(|pid| stat(pid).is_some()));
        drop(output);
        eventually("the program and its child are gone", || {
            pids.iter().all(|pid| stat(pid).is_none())
        });
    }
}

#[test]
fn what_a_program_leaves_behind_does_not_hold_up_its_end() {
    for tty in [None, Some(WinSize { rows: 24, cols: 80 })] {
        for script in [
            "sleep 30 & echo done",
            "trap '' HUP; (while echo noise; do sleep 0.01; done) & echo done",
        ] {
            let start = Instant::now();
            let mut exec = sh(script);
            exec.tty = tty;
            let (out, exit) = finish(&mut guest().exec(&exec).expect("exec").output);
            assert!(out.contains("done"), "{out}");
            assert_eq!(exit, OK);
            assert!(start.elapsed() < Duration::from_secs(10), "{script}");
        }
    }
}

#[test]
fn a_flood_from_the_background_does_not_hide_the_end() {
    // The host reads more slowly than yes writes, so there is always something to read in the guest.
    for tty in [None, Some(WinSize { rows: 24, cols: 80 })] {
        let mut exec = sh("trap '' HUP; yes & sleep 0.3");
        exec.tty = tty;
        let mut output = guest_with_small_buffers().exec(&exec).expect("exec").output;
        let start = Instant::now();
        let exit = loop {
            assert!(start.elapsed() < Duration::from_secs(10), "no exit, tty: {tty:?}");
            match output.next().expect("output") {
                Event::Exit(exit) => break exit,
                _ => thread::sleep(Duration::from_millis(10)),
            }
        };
        assert_eq!(exit, OK);
    }
}

#[test]
fn orphans_are_reaped() {
    let out = run(&sh("(sleep 0.2 >/dev/null 2>&1 & echo $!)")).stdout;
    let pid = String::from_utf8(out).expect("UTF-8").trim().to_owned();
    assert_eq!(
        stat(&pid).expect("runs").1,
        std::process::id(),
        "it was left to this process"
    );
    eventually("the orphan is reaped, not a zombie", || stat(&pid).is_none());
}

#[test]
fn terminal() {
    // It says "next" when only the shell itself is left. While a child runs, some shells swallow a Control-C.
    let mut exec = sh(
        "stty size; test -t 0 -a -t 1 -a -t 2 && echo on a terminal; echo ours >/dev/tty; \
         while read line; do stty size; echo next; done",
    );
    exec.tty = Some(WinSize { rows: 24, cols: 80 });
    let mut process = guest().exec(&exec).expect("exec");
    let out = read_until(&mut process.output, "ours");
    assert!(out.contains("24 80\r\non a terminal"), "{out}");

    guest()
        .resize(process.id, WinSize { rows: 50, cols: 132 })
        .expect("resize");
    process.stdin.write_all(b"\n").expect("write");
    let out = read_until(&mut process.output, "next");
    assert!(out.contains("50 132"), "{out}");

    // Control-C, which only works at a controlling terminal.
    process.stdin.write_all(b"\x03").expect("write");
    let (_, exit) = finish(&mut process.output);
    assert_eq!((exit.code, exit.signal), (130, Some(2)));
}

#[test]
fn only_terminals_have_a_size() {
    let process = guest().exec(&sh("sleep 100")).expect("exec");
    let err = guest()
        .resize(process.id, WinSize { rows: 1, cols: 1 })
        .expect_err("no terminal");
    assert_eq!(err.to_string(), "guest: the program has no terminal");
}

#[test]
fn files_there_and_back() {
    let guest = guest();
    let user = format!("{}:{}", geteuid(), getegid());
    let path = SHARED.dir.join("new/dir/file");
    let name = path.to_str().expect("UTF-8");
    for (content, mode) in [
        (vec![b'a'; 200_000], 0o640),
        (b"short".to_vec(), 0o755),
        (Vec::new(), 0o600),
    ] {
        guest
            .put_file(name, mode, &user, &content[..], LIMITS.time)
            .expect("put");
        let meta = fs::metadata(&path).expect("metadata");
        assert_eq!((meta.mode() & 0o7777, meta.uid()), (mode, geteuid().as_raw()));
        let mut got = Vec::new();
        assert_eq!(
            guest.get_file(name, &mut got, LIMITS).expect("get"),
            content.len() as u64
        );
        assert!(got == content);
    }
    let left: Vec<_> = fs::read_dir(path.parent().expect("a parent")).expect("list").collect();
    assert_eq!(left.len(), 1, "{left:?}");
}

#[test]
fn a_broken_upload_leaves_nothing() {
    let dir = SHARED.dir.join("broken");
    let stream = connect();
    let request = Request::PutFile {
        path: dir.join("file").to_str().expect("UTF-8").to_owned(),
        mode: 0o600,
        user: String::new(),
    };
    frame::send(&stream, &request).expect("request");
    frame::read(&stream).expect("reply");
    frame::write(&stream, Kind::Data, b"half").expect("data");
    eventually("the file is under way", || {
        fs::read_dir(&dir).is_ok_and(|dir| dir.count() == 1)
    });
    assert!(!dir.join("file").exists());
    drop(stream);
    eventually("nothing is left", || {
        fs::read_dir(&dir).is_ok_and(|dir| dir.count() == 0)
    });
}

#[test]
fn files_that_cannot_be_moved() {
    let fifo = SHARED.dir.join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
    assert!(fs::metadata(&fifo).expect("metadata").file_type().is_fifo());
    for (path, want) in [
        (fifo.to_str().expect("UTF-8"), "not a regular file"),
        ("/dev/zero", "not a regular file"),
        ("/", "not a regular file"),
        ("/no/such/file", "No such file"),
    ] {
        let err = guest().get_file(path, io::sink(), LIMITS).expect_err(path).to_string();
        assert!(err.contains(want), "{path}: {err}");
    }
    for (path, mode, user, want) in [
        ("relative", 0o600, "", "not an absolute path"),
        ("/", 0o600, "", "not an absolute path"),
        ("/tmp/..", 0o600, "", "not an absolute path"),
        ("/dev/null/file", 0o600, "", "/dev/null/file"),
        ("/tmp/file", 0o4755, "", "invalid mode"),
        ("/tmp/file", 0o600, "no-such-user", "no user"),
    ] {
        let result = guest().put_file(path, mode, user, &b"x"[..], LIMITS.time);
        let err = result.expect_err(path).to_string();
        assert!(err.contains(want), "{path}: {err}");
    }
}

#[test]
fn ports() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        // Some machines have no IPv6.
        let Ok(server) = TcpListener::bind(address) else {
            assert!(address.starts_with('['), "{address}");
            continue;
        };
        let port = server.local_addr().expect("address").port();
        thread::spawn(move || {
            let (mut stream, _) = server.accept().expect("accept");
            let mut request = String::new();
            stream.read_to_string(&mut request).expect("request");
            write!(stream, "you said {request}").expect("answer");
        });

        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let mut client = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        let (accepted, _) = listener.accept().expect("accept");
        let forward = thread::spawn(move || guest().forward(port, &accepted));
        client.write_all(b"hi").expect("write");
        client.shutdown(std::net::Shutdown::Write).expect("finish");
        let mut answer = String::new();
        client.read_to_string(&mut answer).expect("answer");
        assert_eq!(answer, "you said hi");
        forward.join().expect("no panic").expect("forward");
    }
}

#[test]
fn a_port_without_a_server() {
    // Bound but not listening, so that nobody else gets it.
    let taken = TcpListener::bind("127.0.0.1:0").expect("listen");
    let client = TcpStream::connect(taken.local_addr().expect("address")).expect("connect");
    let port = client.local_addr().expect("address").port();
    let err = guest().forward(port, &client).expect_err("refused");
    assert!(matches!(err, Error::Guest(_)), "{err}");
}

#[test]
fn shutdown_passes_on_the_grace_period() {
    guest().shutdown(Duration::from_millis(1500)).expect("shutdown");
    let grace = SHARED
        .shutdowns
        .lock()
        .expect("lock")
        .recv_timeout(Duration::from_secs(5));
    assert_eq!(grace, Ok(Duration::from_millis(1500)));
}

#[test]
fn nonsense_does_not_stop_the_server() {
    for bytes in [
        &b""[..],
        b"\0",
        b"GET / HTTP/1.1\r\n\r\n",
        b"\x01\xff\xff\xff\xff",
        b"\x01\0\0\0\x02{}",
        b"\x03\0\0\0\x01x",
    ] {
        let mut stream = connect();
        stream.write_all(bytes).expect("write");
        stream.shutdown(std::net::Shutdown::Write).expect("finish");
        let _ = stream.read_to_end(&mut Vec::new());
    }
    guest().wait_ready(Duration::from_secs(5)).expect("still there");
}
