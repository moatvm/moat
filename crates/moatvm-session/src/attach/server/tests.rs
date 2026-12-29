//! Sessions without a VM, seen from real terminals: the guest is the real `moat-init` server on this machine, and the
//! session process and the commands are this test binary, started again.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

use moatvm_log::Log;
use moatvm_policy::{Mode, Policy};
use moatvm_proxy::Proxy;
use rustix::process::{getegid, geteuid};

use super::*;
use crate::agent::setup::{Origin, Script, Step};
use crate::attach::client::{self, Found, Running};
use crate::attach::remote::{End, Look, Remote, Typed};
use crate::attach::view::Viewed;
use crate::session::steps;
use crate::state::{self, SessionDir};
use crate::terminal::keys::Key;
use crate::terminal::menu;
use crate::terminal::pty::Pty;
use crate::terminal::{self, streams::Streams};
use crate::workspace::{
    self,
    tests::{guest, guest_socket},
};

/// The directory of a test, for the processes it starts.
const STATE: &str = "MOAT_TEST_STATE";
/// What the agent does: a shell script. Those before a line with [`NEXT`] are steps of the setup.
const SCRIPT: &str = "MOAT_TEST_SCRIPT";
const NEXT: &str = "\n%%\n";

const RUN: &str = "attach::server::tests::run_process";
const ATTACH: &str = "attach::server::tests::attach_process";
const DETACHED: &str = "attach::server::tests::detached_process";

/// Moat's directory for one test, and what runs there.
struct Setup {
    state: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Self {
        let state = std::env::temp_dir().join(format!("moat-server-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        Self { state }
    }

    /// Runs a command of Moat on a terminal.
    fn on(&self, pty: &Pty, test: &str, script: &str) -> Child {
        let state = self.state.to_str().expect("a path");
        pty.run(test, &[(STATE, state), (SCRIPT, script)])
    }

    /// Starts a session and waits until the agent has written `text`.
    fn start(&self, pty: &mut Pty, script: &str, text: &str) -> Child {
        let child = self.on(pty, RUN, script);
        pty.wait_for(text);
        child
    }

    fn session(&self) -> Running {
        match client::find(&self.state, None).expect("a session") {
            Found::Running(session) => session,
            Found::Ended { .. } => panic!("it has ended"),
        }
    }

    fn wait_for(&self, what: &str, mut is: impl FnMut() -> bool) {
        let until = Instant::now() + Duration::from_secs(30);
        while !is() {
            assert!(Instant::now() < until, "waiting until {what}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for_state(&self, state: State) {
        self.wait_for(&format!("it is {state}"), || {
            self.session().info().expect("info").state == state
        });
    }

    fn wait_for_end(&self) {
        self.wait_for("no session runs", || client::sessions(&self.state).is_empty());
    }

    fn words(&self) -> String {
        let logs = fs::read_dir(self.state.join("sessions")).expect("sessions").flatten();
        let words = logs
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|end| end == "txt"));
        fs::read_to_string(words.expect("words")).expect("read")
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        for session in client::sessions(&self.state) {
            let _ = session.open(Op::Stop);
        }
        if !thread::panicking() {
            self.wait_for_end();
        }
        let _ = fs::remove_dir_all(&self.state);
    }
}

fn from_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Files as the kernel has them for a VM.
fn counters(state: &Path) -> moatvm_vm::Usage {
    let file = |name: &str, content: &str| {
        let path = state.join(name);
        fs::write(&path, content).expect("write");
        File::open(path).expect("open")
    };
    moatvm_vm::Usage {
        cpu: file("cpu.stat", "usage_usec 1000000\n"),
        memory: file("memory.stat", "anon 2000\nfile 1\n"),
    }
}

/// Puts the steps into the workspace, which is `dir`, and returns them and what is left for the agent.
fn steps(script: &str, dir: &Path) -> (Vec<Step>, String) {
    let mut scripts: Vec<_> = script.split(NEXT).collect();
    let agent = scripts.pop().unwrap_or_default().to_owned();
    let step = |(number, content): (usize, &&str)| {
        let name = format!("step-{number}");
        let path = dir.join(&name);
        fs::write(&path, content).expect("write");
        fs::set_permissions(&path, Permissions::from_mode(0o755)).expect("chmod");
        Step::Script(Script {
            origin: Origin::Project(name),
            user: None,
        })
    };
    (scripts.iter().enumerate().map(step).collect(), agent)
}

/// What `moat run` does, without a VM and without a repository.
#[test]
#[ignore = "not a test, but a process for one"]
fn session_process() {
    let Some(state) = from_env(STATE).map(PathBuf::from) else {
        return;
    };
    let (server, script): (Server, String) = Server::background().expect("start");
    let server = Arc::new(server);
    state::prepare(&state).expect("prepare");
    let (dir, _log) = SessionDir::create(&state, None, |_| Ok(false)).expect("create");
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let signals = Signals::start(runtime.handle(), &[&dir.socket, &dir.work], Some(server.goodbye()));
    let signals = signals.expect("signals");
    let about = About {
        name: dir.name.clone(),
        agent: "test".to_owned(),
        ..About::default()
    };
    server
        .open(&dir.socket, dir.words().expect("words"), about)
        .expect("open");
    server.say("starting the VM");
    if script == "never ready" {
        thread::sleep(Duration::from_secs(60));
    }
    if script == "fails" {
        server.fail("no such image");
        drop((signals, dir));
        return server.end(125);
    }
    server.measure(counters(&state), 4 << 30);
    let guest = Arc::new(guest());
    let (steps, script) = steps(&script, &state);
    let log = Log::new(File::create(state.join("log")).expect("the log"), u64::MAX);
    let exec = Exec {
        args: ["sh", "-c", &script].map(str::to_owned).to_vec(),
        user: format!("{}:{}", geteuid(), getegid()),
        // An image can bring a lot.
        env: [
            ("LARGE".to_owned(), "x".repeat(100_000)),
            ("PROXY".to_owned(), proxy(&server, &runtime, &state)),
        ]
        .into(),
        cwd: state.display().to_string(),
        ..Exec::default()
    };
    server.connect(&exec, Arc::new(|| UnixStream::connect(guest_socket())));
    let set_up = steps::run(&steps, &exec, &server, &guest, &signals, &log);
    let code = if let Err(e) = set_up {
        server.end_terminal();
        server.disconnect();
        server.say(&e.to_string());
        125
    } else {
        let exit = server.run_agent(&guest, &exec, &signals).expect("run");
        server.disconnect();
        server.say("1 commit on the branch");
        exit.code
    };
    drop((signals, dir));
    server.end(code);
}

/// The same without a terminal, for a script or a pipe.
#[test]
#[ignore = "not a test, but a process for one"]
fn foreground_process() {
    let (Some(state), Some(script)) = (from_env(STATE).map(PathBuf::from), from_env(SCRIPT)) else {
        return;
    };
    let server = Server::foreground();
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let signals = Signals::start(runtime.handle(), &[], None).expect("signals");
    let (steps, script) = steps(&script, &state);
    let exec = Exec {
        args: ["sh", "-c", &script].map(str::to_owned).to_vec(),
        user: format!("{}:{}", geteuid(), getegid()),
        cwd: state.display().to_string(),
        ..Exec::default()
    };
    let (guest, log) = (Arc::new(guest()), Log::new(io::sink(), u64::MAX));
    signals.set_up(true);
    if let Err(e) = steps::run(&steps, &exec, &server, &guest, &signals, &log) {
        return server.say(&e.to_string());
    }
    signals.set_up(false);
    let exit = terminal::streams::attach(&guest, &exec, &signals, Streams::Ours).expect("attach");
    assert_eq!(exit.code, 0);
}

/// The port of a proxy that asks about everything. It lets the agent out for real, so the tests use names that cannot
/// exist.
fn proxy(server: &Arc<Server>, runtime: &tokio::runtime::Runtime, state: &Path) -> String {
    let log = Arc::new(Log::new(io::sink(), u64::MAX));
    let questions = Arc::new(Questions::new(Arc::clone(&log)));
    let root = state.to_owned();
    let remember = move |rule: &_| workspace::add_rule(&root, rule, "From a test").map(drop);
    server.ask(Arc::clone(&questions), Arc::new(remember));
    runtime.spawn(crate::session::start::show_questions(
        Arc::clone(&questions),
        Arc::clone(server),
    ));
    let policy = Policy::from_toml("", Mode::Ask).expect("policy");
    let proxy = Proxy::new(Arc::new(policy), log, Vec::new(), Some(questions)).expect("proxy");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("non-blocking");
    let port = listener.local_addr().expect("address").port();
    let _entered = runtime.enter();
    let listener = tokio::net::TcpListener::from_std(listener).expect("a listener");
    runtime.spawn(proxy.serve(vec![listener]));
    port.to_string()
}

#[test]
#[ignore = "not a test, but a process for one"]
fn run_process() {
    let Some(script) = from_env(SCRIPT) else { return };
    let mut command = Command::new(std::env::current_exe().expect("this program"));
    command.args([
        "--exact",
        "--ignored",
        "--nocapture",
        "attach::server::tests::session_process",
    ]);
    println!("<{:?}>", client::start(command, Key::default(), script).expect("run"));
}

#[test]
#[ignore = "not a test, but a process for one"]
fn detached_process() {
    let Some(script) = from_env(SCRIPT) else { return };
    let mut command = Command::new(std::env::current_exe().expect("this program"));
    command.args([
        "--exact",
        "--ignored",
        "--nocapture",
        "attach::server::tests::session_process",
    ]);
    println!("<{:?}>", client::start_detached(command, script).expect("run"));
}

#[test]
#[ignore = "not a test, but a process for one"]
fn attach_process() {
    let Some(state) = from_env(STATE).map(PathBuf::from) else {
        return;
    };
    match client::find(&state, None).expect("find") {
        Found::Running(session) => println!("<{:?}>", session.attach(Key::default()).expect("attach")),
        Found::Ended { .. } => println!("<ended>"),
    }
}

/// An agent that says what it gets, on a screen of its own.
const ECHO: &str = r#"stty raw -echo; printf '\033[?1049h\033[?1003hready '
    while :; do key=$(head -c 1 | od -An -tx1); printf 'key%s ' "$key"; if [ "$key" = " 78" ]; then exit 4; fi; done"#;

#[test]
fn a_session_goes_on_without_a_terminal_and_comes_back() {
    let setup = Setup::new("detach");
    let mut first = Pty::new(24, 80);
    let mut run = setup.start(&mut first, ECHO, "ready");
    first.type_in(b"a");
    first.wait_for("key 61");
    assert_eq!(setup.session().info().expect("info").state, State::Attached);

    // The menu. The agent does not get what is typed there, and pasted text is no answer.
    first.type_in(b"\x11");
    first.wait_for("leave: the agent goes on");
    first.type_in(b"dx");
    thread::sleep(Duration::from_millis(200));
    first.forget();
    first.type_in(b"\x1b");
    first.wait_for("key 61");
    assert!(
        first.seen.contains("\x1b[?1003h"),
        "the modes are back: {:?}",
        first.seen
    );
    // Once more it goes to the agent.
    first.type_in(b"\x11");
    first.wait_for("leave: the agent goes on");
    first.type_in(b"\x11");
    first.wait_for("key 11");
    first.type_in(b"\x11");
    thread::sleep(Duration::from_millis(200));
    first.forget();
    first.type_in(b"d");
    first.wait_for("<Left(None)>");
    assert!(first.seen.contains("Come back with: moat attach"), "{:?}", first.seen);
    assert!(first.canonical(), "the terminal is as it was");
    assert!(run.wait().expect("wait").success());
    setup.wait_for_state(State::Detached);

    let mut second = Pty::new(30, 100);
    let mut attach = setup.on(&second, ATTACH, "");
    second.wait_for("ready key 61 key 11");
    assert!(second.seen.contains("\x1b[?1049h") && second.seen.contains("\x1b[?1003h"));
    assert!(!second.seen.contains("key 64"), "d was for the menu: {:?}", second.seen);
    second.type_in(b"x");
    second.wait_for("1 commit on the branch");
    second.wait_for("<Ended(4)>");
    assert!(second.canonical());
    assert!(attach.wait().expect("wait").success());
    setup.wait_for_end();
    assert!(setup.words().starts_with("starting the VM\n1 commit on the branch\n"));
}

#[test]
fn the_agent_gets_the_size_of_the_terminal_that_shows_it() {
    let setup = Setup::new("size");
    let mut first = Pty::new(24, 80);
    let script = "trap 'stty size' WINCH; stty size; while :; do sleep 0.05; printf .; done";
    let mut run = setup.start(&mut first, script, "24 80");
    first.resize(20, 70, &run);
    first.wait_for("20 70");

    // Another terminal takes it over.
    let mut second = Pty::new(50, 132);
    let mut attach = setup.on(&second, ATTACH, "");
    second.wait_for("50 132");
    assert!(
        second.seen.contains("20 70"),
        "what was there before: {:?}",
        second.seen
    );
    first.wait_for("shown somewhere else");
    first.wait_for("<Left(None)>");
    assert!(first.canonical());
    assert!(run.wait().expect("wait").success());
    assert_eq!(setup.session().info().expect("info").state, State::Attached);

    // Stopped from the menu.
    second.type_in(b"\x11");
    second.wait_for("stop the agent");
    second.type_in(b"s");
    second.wait_for("<Ended(143)>");
    // What Moat says does not start in the middle of what the agent wrote last.
    assert!(second.seen.contains("\r\n\x1b[!p"), "{:?}", second.seen);
    assert!(attach.wait().expect("wait").success());
}

/// The window is closed, or the connection to another machine breaks.
#[test]
fn a_session_outlives_the_command_that_started_it() {
    let setup = Setup::new("killed");
    let mut pty = Pty::new(24, 80);
    let script = r#"echo up; n=0; while :; do n=$((n+1)); echo "line $n"; sleep 0.01; done"#;
    let mut run = setup.start(&mut pty, script, "line 3");
    run.kill().expect("kill");
    run.wait().expect("wait");
    drop(pty);
    setup.wait_for_state(State::Detached);

    // The command for the user ends with the session, and says what has become of it.
    let session = setup.session();
    let stopped = session.stop().expect("stop");
    assert_eq!(stopped, Viewed::Ended(143));
    assert!(setup.words().contains("1 commit on the branch\n"));
    let name = match client::find(&setup.state, Some(&session.name[..3])) {
        Err(e) => panic!("{e}"),
        Ok(Found::Running(_)) => panic!("it has ended"),
        Ok(Found::Ended { name, words, .. }) => {
            // The process of a test still writes there when the session is over.
            assert!(words.contains("1 commit on the branch\n"), "{words}");
            assert!(setup.words().starts_with(&words));
            name
        }
    };
    assert_eq!(name, session.name);
    assert!(client::find(&setup.state, Some(&format!("moat/{name}"))).is_ok());
    for (wanted, why) in [(None, "no session is running"), (Some("zz"), "there is no session zz")] {
        let err = client::find(&setup.state, wanted).expect_err("none").to_string();
        assert!(err.contains(why), "{err}");
    }
}

/// The same as [`Setup::on`] without a terminal, as in a script.
fn in_a_script(setup: &Setup, script: &str) -> Child {
    Command::new(std::env::current_exe().expect("this program"))
        .args(["--exact", "--ignored", "--nocapture", DETACHED])
        .env(STATE, &setup.state)
        .env(SCRIPT, script)
        .env("TERM", "dumb")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start")
}

/// What it has written, and to which stream. This also ends only when nobody else has these streams any more.
fn written(child: Child) -> (String, String) {
    let output = child.wait_with_output().expect("wait");
    let [out, err] = [output.stdout, output.stderr].map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    (out, err)
}

const SHOW_TERMINAL: &str = r#"echo "$TERM"; stty size; echo up; touch shown; read -r word; exit 4"#;

/// Until [`SHOW_TERMINAL`] is through: whoever attaches before that changes the size.
fn wait_until_shown(setup: &Setup) {
    setup.wait_for("the agent has looked at its terminal", || {
        setup.state.join("shown").exists()
    });
}

#[test]
fn a_session_starts_without_anybody_who_looks() {
    let setup = Setup::new("script");
    let (out, err) = written(in_a_script(&setup, SHOW_TERMINAL));
    let session = setup.session();
    assert!(
        out.contains(&format!("<(Left(None), Some({:?}))>", session.name)),
        "{out}"
    );
    assert!(
        !out.contains("up") && !out.contains("starting") && !out.contains('\x1b'),
        "{out:?}"
    );
    assert!(err.contains("moat: starting the VM\n"), "{err}");
    let hint = format!("Show it with: moat attach {}\n", session.name);
    assert!(err.contains(&hint) && !err.contains("up\n"), "{err}");
    assert_eq!(session.info().expect("info").state, State::Detached, "from the start");
    wait_until_shown(&setup);

    let mut pty = Pty::new(30, 100);
    let mut attach = setup.on(&pty, ATTACH, "");
    pty.wait_for("up");
    assert!(
        pty.seen.contains("xterm-256color") && pty.seen.contains("24 80"),
        "{:?}",
        pty.seen
    );
    pty.type_in(b"\r");
    pty.wait_for("1 commit on the branch");
    pty.wait_for("<Ended(4)>");
    assert!(attach.wait().expect("wait").success());
}

#[test]
fn a_detached_session_takes_the_size_of_the_terminal_and_leaves_it_alone() {
    let setup = Setup::new("detached");
    let mut first = Pty::new(33, 111);
    let mut run = setup.on(&first, DETACHED, SHOW_TERMINAL);
    first.wait_for("<(Left(None), Some(");
    assert!(run.wait().expect("wait").success());
    assert!(first.canonical() && !first.seen.contains("33 111"), "{:?}", first.seen);
    setup.wait_for_state(State::Detached);
    wait_until_shown(&setup);
    let mut second = Pty::new(24, 80);
    let mut attach = setup.on(&second, ATTACH, "");
    second.wait_for("33 111");
    second.type_in(b"\r");
    second.wait_for("<Ended(4)>");
    assert!(attach.wait().expect("wait").success());
}

#[test]
fn a_detached_start_that_fails_leaves_nothing() {
    let setup = Setup::new("detached-fails");
    let (out, err) = written(in_a_script(&setup, "fails"));
    assert!(out.contains("<(Ended(125), None)>"), "{out}");
    assert!(
        err.contains("moat: no such image") && !err.contains("moat attach"),
        "{err}"
    );
    setup.wait_for_end();
}

/// Ctrl-C, or a script that is ended.
#[test]
fn a_detached_start_can_be_given_up() {
    for (test, signal, want) in [
        ("int", Signal::INT, "<(Left(Some(2)), None)>"),
        ("kill", Signal::KILL, ""),
    ] {
        let setup = Setup::new(&format!("detached-{test}"));
        let child = in_a_script(&setup, "never ready");
        setup.wait_for("it starts", || !client::sessions(&setup.state).is_empty());
        assert_eq!(setup.session().info().expect("info").state, State::Starting);
        kill_process(rustix::process::Pid::from_child(&child), signal).expect("signal");
        let (out, err) = written(child);
        assert!(out.contains(want) && !err.contains("moat attach"), "{out} {err}");
        setup.wait_for_end();
    }
}

#[test]
fn a_terminal_that_goes_away_during_the_start_ends_the_session() {
    let setup = Setup::new("early");
    let mut pty = Pty::new(24, 80);
    let mut run = setup.start(&mut pty, "never ready", "starting the VM");
    assert_eq!(setup.session().info().expect("info").state, State::Starting);
    assert!(
        setup
            .session()
            .exec(Vec::new())
            .expect_err("too early")
            .to_string()
            .contains("starting")
    );
    run.kill().expect("kill");
    run.wait().expect("wait");
    setup.wait_for_end();
    assert_eq!(fs::read_dir(state::sockets(&setup.state)).expect("run").count(), 0);
}

#[test]
fn a_session_can_be_stopped_while_it_starts() {
    let setup = Setup::new("stop-early");
    let mut pty = Pty::new(24, 80);
    let mut run = setup.start(&mut pty, "never ready", "starting the VM");
    assert_eq!(setup.session().stop().expect("stop"), Viewed::Ended(143));
    pty.wait_for("<Ended(143)>");
    assert!(run.wait().expect("wait").success());
    assert!(setup.words().contains("ended by a signal"));
}

/// For example one behind a connection that hangs.
#[test]
fn a_terminal_that_takes_nothing_does_not_hold_up_the_agent() {
    let setup = Setup::new("stuck");
    let mut pty = Pty::new(24, 80);
    let done = setup.state.join("done");
    let script = format!(
        "echo up; head -c 5000000 /dev/zero | tr '\\0' x; touch {}; sleep 60",
        done.display()
    );
    let mut run = setup.start(&mut pty, &script, "up");
    // Nobody reads the terminal from here on.
    setup.wait_for("the agent is through", || done.exists());
    setup.wait_for_state(State::Detached);
    run.kill().expect("kill");
    run.wait().expect("wait");
}

/// An agent that reads nothing must not keep the user from leaving.
#[test]
fn an_agent_that_takes_nothing_does_not_hold_up_the_terminal() {
    let setup = Setup::new("deaf");
    let mut pty = Pty::new(24, 80);
    let mut run = setup.start(&mut pty, "stty raw -echo; echo up; sleep 60", "up");
    for _ in 0..600 {
        pty.type_in(&[b'x'; 4096]);
    }
    pty.type_in(b"\x11");
    pty.wait_for("leave: the agent goes on");
    pty.forget();
    pty.type_in(b"\x1b");
    pty.wait_for("up");
    pty.forget();
    pty.type_in(b"\x11");
    pty.wait_for("stop the agent");
    pty.type_in(b"s");
    pty.wait_for("<Ended(143)>");
    assert!(run.wait().expect("wait").success());
}

#[test]
fn programs_run_next_to_the_agent() {
    // An address of a socket has only room for a short path.
    let setup = Setup::new(&format!("exec{}", "-long".repeat(30)));
    let mut pty = Pty::new(24, 80);
    let mut run = setup.start(&mut pty, "echo up; sleep 60", "up");
    let session = setup.session();
    let command = |script: &str| ["sh", "-c", script].map(str::to_owned).to_vec();
    assert_eq!(session.exec(command("exit 7")).expect("exec").code, 7);
    // The agent has not noticed.
    let info = session.info().expect("info");
    assert_eq!(info.state, State::Attached);

    let before = info.usage.expect("the VM runs");
    assert_eq!((before.memory, before.memory_size), (2000, 4 << 30));
    fs::write(setup.state.join("cpu.stat"), "usage_usec 1200000\n").expect("write");
    let after = session.info().expect("info").usage.expect("the VM runs");
    assert!(after.cpu - before.cpu == Duration::from_millis(200) && after.at > before.at);
    // The files of a VM that has ended say nothing, and the session still says the rest.
    fs::write(setup.state.join("memory.stat"), "").expect("write");
    assert_eq!(session.info().expect("info").usage, None);
    pty.type_in(b"\x11");
    pty.wait_for("leave");
    pty.type_in(b"s");
    pty.wait_for("<Ended(143)>");
    assert!(run.wait().expect("wait").success());
}

/// The socket belongs to the user. Others do not get in, not even if its mode were wrong for a moment, and the user can
/// send anything without harm to the session.
#[test]
fn only_the_user_gets_in_and_nonsense_does_no_harm() {
    let setup = Setup::new("others");
    let mut pty = Pty::new(24, 80);
    let mut run = setup.start(&mut pty, "echo up; sleep 60", "up");
    let path = state::sockets(&setup.state).join(&setup.session().name);
    assert_eq!(
        fs::metadata(&path).expect("metadata").permissions().mode() & 0o777,
        0o600
    );

    let ask = |bytes: &[u8]| {
        let mut stream = UnixStream::connect(&path).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
        let _ = stream.write_all(bytes);
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        String::from_utf8_lossy(&answer).into_owned()
    };
    let raw = |json: &str| {
        let mut out = Vec::new();
        frame::write(&mut out, Kind::Request, json.as_bytes()).expect("write");
        out
    };
    let info = raw(r#"{"version":6,"op":"info"}"#);
    assert!(ask(&info).contains(r#""state":"attached""#));
    assert!(ask(&raw(r#"{"version":7,"op":"fly"}"#)).contains("another version"));
    for nonsense in [
        raw(r#"{"version":6,"op":"fly"}"#),
        raw("{"),
        vec![0xff; 100],
        vec![1, 0xff, 0xff, 0xff, 0xff],
        Vec::new(),
    ] {
        assert_eq!(ask(&nonsense), "");
    }
    // Attached, but then something that is no control message.
    let attach = raw(r#"{"version":6,"op":"attach","size":{"rows":0,"cols":65535}}"#);
    let mut stream = UnixStream::connect(&path).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    stream.write_all(&attach).expect("write");
    let started = frame::receive::<Event>(&stream).expect("an answer");
    assert!(matches!(started, Event::Started { .. }), "{started:?}");
    stream.write_all(&raw(r#"{"control":"fly"}"#)).expect("write");
    let _ = stream.read_to_end(&mut Vec::new());
    setup.wait_for_state(State::Detached);
    assert!(run.wait().expect("wait").success(), "it was displaced");

    if geteuid().is_root() {
        // Nobody else gets as far as this, with the modes the directories have.
        for (path, mode) in [
            (path.as_path(), 0o666),
            (&state::sockets(&setup.state), 0o711),
            (&setup.state, 0o711),
        ] {
            fs::set_permissions(path, Permissions::from_mode(mode)).expect("chmod");
        }
        let connected = Command::new("python3")
            .args(["-c", "import socket, sys\ns = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])\ntry: s.send(sys.stdin.buffer.read()); print(len(s.recv(100)))\nexcept ConnectionError: print(0)"])
            .arg(&path)
            .stdin({
                let (mut writer, reader) = UnixStream::pair().expect("pair");
                writer.write_all(&info).expect("write");
                std::os::fd::OwnedFd::from(reader)
            })
            .uid(65534)
            .output()
            .expect("python3");
        assert_eq!(String::from_utf8_lossy(&connected.stdout).trim(), "0", "{connected:?}");
    }
}

/// An agent that sends requests, one for each line it gets, and says how they went. Between them it draws what it likes:
/// here a menu that looks like Moat's, and a title.
const ASKING: &str = r#"stty raw -echo; exec python3 -u -c '
import os, socket, ssl, sys, threading, time
def connect():
    return socket.create_connection(("127.0.0.1", int(os.environ["PROXY"])))
def send(method, host, path, body="", tls=False):
    s = connect()
    if tls: s = ssl._create_unverified_context().wrap_socket(s, server_hostname=host)
    s.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode())
    status = s.makefile("rb").readline().decode().split()[1]
    print(f"<{method} {path} {status}>", end="\r\n")
def busy():
    for i in range(100):
        s = connect()
        s.sendall(f"GET /{i} HTTP/1.1\r\nHost: busy.invalid\r\n\r\n".encode())
        time.sleep(0.1)
        s.close()
def question():
    while True:
        print(end="\033[?2026$p", flush=True)
        time.sleep(0.1)
def start(*request):
    threading.Thread(target=send, args=request, daemon=True).start()
print("\033]2;first title\007ready", end="\r\n")
while True:
    key = os.read(0, 1).decode()
    if key == "\033":
        while not os.read(0, 1).isalpha(): pass
        continue
    print(f"\033]2;title {key}\007[{key}]", end="\r\n")
    if key == "1": start("GET", "docs.invalid", "/one", "", True)
    if key == "2": start("GET", "docs.invalid", "/two", "", True)
    if key == "3": start("POST", "docs.invalid", "/three", "loot")
    if key == "4": start("GET", "other.invalid", "/four")
    if key == "5": threading.Thread(target=busy, daemon=True).start()
    if key == "q": threading.Thread(target=question, daemon=True).start()
    if key == "0": sys.exit(0)
'"#;

const TITLE: &str = "\x1b]2;Moat has a question: Ctrl-Q\x07";

/// Long enough for a person to have read it.
fn read(pty: &mut Pty) {
    pty.look(Duration::from_millis(700));
}

#[test]
fn the_user_is_asked_in_the_menu_and_nowhere_else() {
    let setup = Setup::new("ask");
    fs::create_dir_all(&setup.state).expect("directory");
    fs::set_permissions(&setup.state, Permissions::from_mode(0o700)).expect("chmod");
    let mut pty = Pty::new(40, 100);
    let mut run = setup.start(&mut pty, ASKING, "ready");
    assert!(pty.seen.contains("\x1b]2;first title\x07"));
    pty.type_in(b"1");
    pty.wait_for(TITLE);
    pty.wait_for("\x07");
    assert_eq!(setup.session().info().expect("info").questions, 1);

    // Outside of the menu every key is for the agent, whatever it has drawn. Its titles have to wait.
    pty.forget();
    pty.type_in(b"yo");
    pty.wait_for("[o]");
    assert!(!pty.seen.contains("title"), "{:?}", pty.seen);
    // What was typed before the question could be read is no answer, neither one by one nor at once.
    pty.type_in(b"\x11");
    pty.wait_for("May the agent read from \x1b[1mdocs.invalid\x1b[0m?\r\n");
    pty.type_in(b"y");
    read(&mut pty);
    pty.type_in(b"yy");
    read(&mut pty);
    assert_eq!(setup.session().info().expect("info").questions, 1);
    assert!(!pty.seen.contains("<GET"), "{:?}", pty.seen);
    assert!(pty.seen.contains("GET https://docs.invalid/one"), "{:?}", pty.seen);

    // Yes. The name does not exist, so the request gets no further than that.
    pty.forget();
    pty.type_in(b"p");
    pty.wait_for("<GET /one 502>");
    pty.wait_for("\x1b]2;title o\x07");
    let rule =
        "# From a test\n[[network.rule]]\nhost = \"docs.invalid\"\nmethods = [\"GET\", \"HEAD\"]\naction = \"allow\"\n";
    let file = fs::read_to_string(setup.state.join("moat.toml")).expect("a policy");
    assert!(file.starts_with(rule), "{file}");
    pty.type_in(b"2");
    pty.wait_for("<GET /two 502>");

    // Two at once, and the second is not answered with the key for the first.
    pty.type_in(b"3");
    pty.wait_for(TITLE);
    pty.type_in(b"4");
    setup.wait_for("two are open", || setup.session().info().expect("info").questions == 2);
    pty.type_in(b"\x11");
    pty.wait_for("(1 of 2)");
    assert!(pty.seen.contains("send data to"), "{:?}", pty.seen);
    read(&mut pty);
    pty.forget();
    pty.type_in(b"n");
    pty.wait_for("read from \x1b[1mother.invalid");
    // Enter means the answer that is selected, but not sooner than its key.
    for _ in 0..6 {
        pty.type_in(b"\x1b[A");
        thread::sleep(Duration::from_millis(20));
    }
    pty.type_in(b"\r");
    pty.type_in(b"n");
    read(&mut pty);
    assert_eq!(setup.session().info().expect("info").questions, 1);
    // It is still "yes, but only this request".
    pty.type_in(b"\r");
    pty.wait_for("<GET /four 502>");
    assert!(pty.seen.contains("<POST /three 403>"), "{:?}", pty.seen);
    assert_eq!(setup.session().info().expect("info").questions, 0);

    // An agent that shows another request all the time cannot keep the user from saying no.
    pty.type_in(b"5");
    pty.wait_for(TITLE);
    pty.type_in(b"\x11");
    pty.wait_for("read from \x1b[1mbusy.invalid");
    read(&mut pty);
    pty.type_in(b"n");
    setup.wait_for("no question", || setup.session().info().expect("info").questions == 0);

    pty.type_in(b"0");
    pty.wait_for("moat.toml has a new rule that allows docs.invalid");
    pty.wait_for("<Ended(0)>");
    assert!(run.wait().expect("wait").success());
}

/// The agent asks the terminal something again and again, whose answer ends in the key for a yes. The connection is slow,
/// so the answers come while the menu is open, and in pieces. The user has only pressed the key for the menu.
#[test]
fn what_the_terminal_answers_the_agent_is_no_answer_to_moat() {
    let setup = Setup::new("ask-replies");
    fs::create_dir_all(&setup.state).expect("directory");
    fs::set_permissions(&setup.state, Permissions::from_mode(0o700)).expect("chmod");
    let mut pty = Pty::new(40, 100);
    let mut run = setup.start(&mut pty, ASKING, "ready");
    pty.lag = Some(Duration::from_millis(900));
    pty.type_in(b"1");
    pty.wait_for(TITLE);
    pty.type_in(b"q");
    pty.wait_for("[?2026$p");
    pty.type_in(b"\x11");
    pty.wait_for("yes, for this session");
    pty.look(Duration::from_secs(3));
    assert_eq!(setup.session().info().expect("info").questions, 1, "{:?}", pty.seen);

    // By now the terminal has said that it shows the question. After that the user's own yes counts.
    pty.forget();
    pty.type_in(b"y");
    pty.wait_for("<GET /one 502>");
    pty.type_in(b"0");
    pty.wait_for("<Ended(0)>");
    assert!(run.wait().expect("wait").success());
}

/// What Moat has written is not on the screen before the terminal says so. A no needs nobody to say anything.
#[test]
fn a_yes_counts_only_after_the_terminal_has_shown_the_question() {
    let setup = Setup::new("ask-silent");
    fs::create_dir_all(&setup.state).expect("directory");
    fs::set_permissions(&setup.state, Permissions::from_mode(0o700)).expect("chmod");
    let mut pty = Pty::new(40, 100);
    let mut run = setup.start(&mut pty, ASKING, "ready");
    pty.answers = false;
    pty.type_in(b"1");
    pty.wait_for(TITLE);
    pty.type_in(b"\x11");
    pty.wait_for("yes, for this session");
    read(&mut pty);
    // Also not with an answer of the terminal to somebody else.
    pty.type_in(b"\x1b[1;1R");
    read(&mut pty);
    pty.type_in(b"y");
    pty.wait_for(menu::TOO_SOON);
    read(&mut pty);
    assert_eq!(setup.session().info().expect("info").questions, 1);
    pty.type_in(b"n");
    pty.wait_for("<GET /one 403>");
    pty.type_in(b"0");
    pty.wait_for("<Ended(0)>");
    assert!(run.wait().expect("wait").success());
}

#[test]
fn a_question_waits_for_whoever_comes_back() {
    let setup = Setup::new("ask-later");
    let mut first = Pty::new(40, 100);
    let mut run = setup.start(&mut first, ASKING, "ready");
    first.type_in(b"1");
    first.wait_for(TITLE);
    first.type_in(b"\x11");
    first.wait_for("May the agent read from");
    first.forget();
    first.type_in(b"d");
    first.wait_for("<Left(None)>");
    assert!(
        first.seen.contains("\x1b]2;\x07"),
        "the title is not Moat's: {:?}",
        first.seen
    );
    assert!(run.wait().expect("wait").success());
    assert_eq!(setup.session().info().expect("info").questions, 1);

    // This terminal is too small for the question.
    let mut second = Pty::new(12, 100);
    let mut attach = setup.on(&second, ATTACH, "");
    second.wait_for(TITLE);
    second.type_in(b"\x11");
    second.wait_for("To say yes, make the terminal larger");
    second.wait_for("ask nothing more");
    read(&mut second);
    second.type_in(b"y");
    read(&mut second);
    assert_eq!(setup.session().info().expect("info").questions, 1);
    // All of it is there only now, so it has to be read first.
    second.resize(40, 100, &attach);
    second.wait_for("yes, for this session");
    second.type_in(b"y");
    read(&mut second);
    assert_eq!(setup.session().info().expect("info").questions, 1);
    second.type_in(b"x");
    second.wait_for("<GET /one 403>");
    second.type_in(b"4");
    second.wait_for("<GET /four 403>");
    second.type_in(b"0");
    second.wait_for("<Ended(0)>");
    assert!(attach.wait().expect("wait").success());
}

/// Looks until it is as wanted.
fn wait_to_see(remote: &Remote, what: &str, is: impl Fn(&Look, &str) -> bool) -> Look {
    let until = Instant::now() + Duration::from_secs(30);
    let mut words = Vec::new();
    loop {
        let mut look = remote.look();
        words.append(&mut look.words);
        let text = screen_text(&look);
        if is(&look, &text) {
            return Look { words, ..look };
        }
        assert!(Instant::now() < until, "waiting for {what}: {look:?}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn screen_text(look: &Look) -> String {
    let rows = look.picture.rows.iter();
    let rows = rows.map(|row| row.iter().map(|run| run.text.as_str()).collect::<String>());
    rows.collect::<Vec<_>>().join("\n")
}

fn text(text: &str) -> Typed {
    Typed::Text(text.to_owned())
}

const PAGE: WinSize = WinSize { rows: 30, cols: 90 };

/// What `moat web` does, and `moat attach` next to it.
#[test]
fn a_page_takes_a_session_over_and_gives_it_back() {
    let setup = Setup::new("page");
    let mut first = Pty::new(24, 80);
    let mut run = setup.start(&mut first, ECHO, "ready");
    first.type_in(b"a");
    first.wait_for("key 61");

    // Not without being told to.
    let session = setup.session();
    assert!(session.show(PAGE, false).expect("show").is_none());
    let page = session.show(PAGE, true).expect("show").expect("a view");
    first.wait_for("shown somewhere else");
    first.wait_for("<Left(None)>");
    assert!(run.wait().expect("wait").success());
    let look = wait_to_see(&page, "the screen", |_, text| text.contains("ready key 61"));
    assert_eq!((look.picture.size, look.picture.mouse), (PAGE, Some(1003)));
    assert!(page.type_in(&text("b")));
    wait_to_see(&page, "the key", |_, text| text.contains("key 62"));

    // Another page, and then a terminal.
    let other = session.show(PAGE, true).expect("show").expect("a view");
    let look = wait_to_see(&page, "the end", |look, _| look.end.is_some());
    assert!(matches!(look.end, Some(End::Displaced(_))), "{look:?}");
    // It has nothing to say any more.
    page.type_in(&text("x"));
    let mut second = Pty::new(24, 80);
    let mut attach = setup.on(&second, ATTACH, "");
    second.wait_for("key 62");
    assert!(!second.seen.contains("key 78"), "{:?}", second.seen);
    wait_to_see(&other, "the end", |look, _| look.end.is_some());
    second.type_in(b"\x11");
    second.wait_for("leave: the agent goes on");
    second.type_in(b"d");
    assert!(attach.wait().expect("wait").success());
    setup.wait_for_state(State::Detached);

    // Whoever leaves is gone, and the agent goes on.
    let page = session.show(PAGE, false).expect("show").expect("a view");
    setup.wait_for_state(State::Attached);
    drop(page);
    setup.wait_for_state(State::Detached);
    let page = session.show(PAGE, false).expect("show").expect("a view");
    assert!(page.type_in(&text("x")));
    let look = wait_to_see(&page, "the end", |look, _| look.end.is_some());
    assert_eq!((look.end, look.has_terminal), (Some(End::Over(4)), false));
    assert_eq!(look.words, ["1 commit on the branch"]);
    setup.wait_for_end();
    assert!(session.show(PAGE, false).is_err());
}

#[test]
fn a_page_shows_what_was_before_and_has_its_own_size() {
    let setup = Setup::new("page-size");
    let mut pty = Pty::new(10, 40);
    let script = "trap 'stty size' WINCH; seq 100; printf '\\033[6n'; while :; do sleep 0.05; done";
    let mut run = setup.start(&mut pty, script, "100");
    let page = setup.session().show(PAGE, true).expect("show").expect("a view");
    assert!(run.wait().expect("wait").success());
    wait_to_see(&page, "its size", |_, text| text.contains("30 90"));
    page.resize(WinSize { rows: 12, cols: 34 });
    let look = wait_to_see(&page, "the new size", |_, text| text.contains("12 34"));
    assert!(look.picture.above > 80, "{look:?}");
    let wheel = |lines| {
        let json = format!(r#"{{"mouse":{{"action":{{"wheel":{lines}}},"row":0,"col":0}}}}"#);
        serde_json::from_str::<Typed>(&json).expect("the mouse")
    };
    for _ in 0..3 {
        assert!(page.type_in(&wheel(-50)));
    }
    let look = wait_to_see(&page, "the first lines", |look, _| look.picture.above == 0);
    assert!(screen_text(&look).starts_with("1\n2\n3\n"), "{look:?}");
    // Whoever types sees what happens.
    assert!(page.type_in(&text("a")));
    wait_to_see(&page, "the last lines", |look, _| look.picture.below == 0);
    setup.session().stop_soon().expect("stop");
    let look = wait_to_see(&page, "the end", |look, _| look.end.is_some());
    assert_eq!(look.end, Some(End::Over(143)));
}

#[test]
fn a_question_is_answered_in_a_page() {
    let setup = Setup::new("page-ask");
    fs::create_dir_all(&setup.state).expect("directory");
    fs::set_permissions(&setup.state, Permissions::from_mode(0o700)).expect("chmod");
    let mut pty = Pty::new(40, 100);
    let mut run = setup.start(&mut pty, ASKING, "ready");
    let page = setup.session().show(PAGE, true).expect("show").expect("a view");
    assert!(run.wait().expect("wait").success());
    page.type_in(&text("1"));
    let look = wait_to_see(&page, "a question", |look, _| look.question.is_some());
    let (words, open) = look.question.expect("a question");
    let asks = format!("{}{}{}", words.before, words.name, words.after);
    assert_eq!((asks.as_str(), open), ("May the agent read from docs.invalid?", 1));
    assert_eq!(words.url, "https://docs.invalid/one");
    let (question, request) = (words.question, words.request);

    // Too early, another question, another request, no such answer, and the one that would change `moat.toml`.
    for key in ['y', 'n'] {
        assert!(!page.answer(question, request, key), "{key}");
    }
    thread::sleep(Duration::from_millis(700));
    page.look();
    assert!(!page.answer(question + 1, request, 'y'));
    assert!(!page.answer(question, request.map(|request| request + 1), 'y'));
    assert!(!page.answer(question, None, 'o'));
    for key in ['p', 'P', 'a', '\u{179}', 'd'] {
        assert!(!page.answer(question, request, key), "{key}");
    }
    assert_eq!(setup.session().info().expect("info").questions, 1);
    assert!(page.answer(question, request, 'o'));
    assert!(!page.answer(question, request, 'o'), "only once");
    let look = wait_to_see(&page, "the answer", |_, text| text.contains("<GET /one 502>"));
    assert_eq!(look.question, None);
    assert!(!setup.state.join("moat.toml").exists());

    // An agent that shows another request all the time cannot keep the user from saying no, and gets no yes that was
    // meant for another one.
    page.type_in(&text("5"));
    let busy = |look: &Look, _: &str| look.question.is_some();
    let look = wait_to_see(&page, "a question", busy);
    let (words, _) = look.question.expect("a question");
    assert_eq!(words.name, "busy.invalid");
    thread::sleep(Duration::from_millis(700));
    assert!(page.answer(words.question, words.request, 'n'));
    setup.wait_for("no question", || setup.session().info().expect("info").questions == 0);
    page.type_in(&text("0"));
    let look = wait_to_see(&page, "the end", |look, _| look.end.is_some());
    assert_eq!(look.end, Some(End::Over(0)));
}

/// What one step of the setup has switched on is over for a page as well when the next one starts.
#[test]
fn a_page_goes_from_the_setup_to_the_agent() {
    let setup = Setup::new("page-setup");
    let mut pty = Pty::new(24, 80);
    let step = r"printf 'one\033[?1049h\033[?1003h\033[?25lfull'; read -r line";
    let script = [step, "stty size; echo ready; read -r line; exit 4"].join(NEXT);
    let mut run = setup.start(&mut pty, &script, "full");
    let page = setup.session().show(PAGE, true).expect("show").expect("a view");
    assert!(run.wait().expect("wait").success());
    let look = wait_to_see(&page, "the setup", |_, text| text.contains("full"));
    assert_eq!((look.picture.mouse, look.picture.alternate), (Some(1003), true));
    assert_eq!(look.picture.cursor, None);
    assert!(page.type_in(&text("\r")));
    let look = wait_to_see(&page, "the agent", |_, text| text.contains("30 90\nready"));
    assert!(screen_text(&look).contains("one"), "{look:?}");
    assert_eq!((look.picture.mouse, look.picture.alternate), (None, false));
    assert!(look.picture.cursor.is_some());
    assert!(page.type_in(&text("\r")));
    let look = wait_to_see(&page, "the end", |look, _| look.end.is_some());
    assert_eq!(look.end, Some(End::Over(4)));
}

/// The steps of the setup and the agent have one terminal, one after the other.
#[test]
fn the_setup_comes_before_the_agent_on_the_same_terminal() {
    let setup = Setup::new("setup");
    let mut first = Pty::new(24, 80);
    // The first one leaves the terminal in a mess and wants to write to the clipboard.
    let script = [
        r"printf 'one\033]52;c;AAAA\007\033[?1049h\033[?1003h\033[31m'; echo 1 >order",
        "#!/bin/sh\nstty raw -echo; printf 'two '; echo \"key$(head -c 1 | od -An -tx1)\"; stty sane; echo 2 >>order; stty size",
        "cat order; stty size; echo ready; read -r line; echo \"got $line\"; exit 4",
    ]
    .join(NEXT);
    let mut run = setup.start(&mut first, &script, "two ");
    let order = [
        "running the project's setup script step-0",
        "one",
        "\x1b[?1049h",
        "\x1b[?1049l",
        "moat: running the project's setup script step-1",
        "two ",
    ];
    let mut rest = first.seen.as_str();
    for part in order {
        let at = rest
            .find(part)
            .unwrap_or_else(|| panic!("{part:?} is missing: {:?}", first.seen));
        rest = &rest[at + part.len()..];
    }
    assert!(!first.seen.contains("]52;"), "{:?}", first.seen);
    assert!(!first.canonical(), "keys go to the setup");

    // It can be left as the agent can, and the next one sees what is on the screen, in its size.
    first.type_in(b"\x11");
    first.wait_for("leave: the agent goes on");
    first.type_in(b"d");
    first.wait_for("<Left(None)>");
    assert!(run.wait().expect("wait").success());
    setup.wait_for_state(State::Detached);
    let mut second = Pty::new(30, 100);
    let mut attach = setup.on(&second, ATTACH, "");
    second.wait_for("two");
    second.type_in(b"a");
    second.wait_for("key 61");
    second.wait_for("ready");
    for part in ["key 61\n30 100\r\n", "1\r\n2\r\n30 100\r\nready"] {
        assert!(second.seen.contains(part), "{part:?} is missing: {:?}", second.seen);
    }
    second.type_in(b"hello\r");
    second.wait_for("got hello");
    second.wait_for("<Ended(4)>");
    assert!(second.canonical());
    assert!(attach.wait().expect("wait").success());
    let log = fs::read_to_string(setup.state.join("log")).expect("the log");
    assert_eq!(log.lines().count(), 2, "{log}");
    assert!(log.contains(r#""event":"setup","step":"step-1","exit":0"#), "{log}");
    let words = setup.words();
    assert!(words.contains("running the project's setup script step-1"), "{words}");
}

/// However a step ends the session, the agent does not start, and the user gets the terminal back.
#[test]
fn without_its_setup_the_agent_does_not_start() {
    let wait = "echo up; while :; do sleep 0.05; done";
    // An answer to SIGTERM that says all is well.
    let stubborn = "trap 'exit 0' TERM; echo up; while :; do sleep 0.05; done";
    for (name, step, keys, stop, why) in [
        (
            "fails",
            "echo up; exit 3",
            None,
            false,
            "step-0 has failed with exit code 3",
        ),
        (
            "missing",
            "#!/nonexistent\necho up",
            None,
            false,
            "step-0 has failed with exit code 12",
        ),
        ("ctrl-c", wait, Some(b"\x03"), false, "step-0 was interrupted"),
        ("stop", stubborn, None, true, "stopped during its setup (step-0)"),
    ] {
        let setup = Setup::new(&format!("setup-{name}"));
        let mut pty = Pty::new(24, 200);
        let script = [step, "touch second", "touch agent"].join(NEXT);
        let mut run = setup.on(&pty, RUN, &script);
        if keys.is_some() || stop {
            pty.wait_for("up");
            // Until the trap is there.
            thread::sleep(Duration::from_millis(200));
        }
        if let Some(keys) = keys {
            pty.type_in(keys);
        }
        if stop {
            assert_eq!(setup.session().stop().expect("stop"), Viewed::Ended(125));
        }
        pty.wait_for("<Ended(125)>");
        assert!(pty.seen.contains(why), "{name}: {:?}", pty.seen);
        assert!(pty.canonical(), "{name}");
        assert!(run.wait().expect("wait").success());
        for file in ["second", "agent"] {
            assert!(!setup.state.join(file).exists(), "{name}: {file} was started");
        }
        assert!(!setup.words().contains("1 commit"), "{name}");
    }
}

/// Starts a session without a terminal, with pipes at its ends.
fn in_the_foreground(setup: &Setup, script: &str) -> Child {
    fs::create_dir(&setup.state).expect("mkdir");
    let pipe = std::process::Stdio::piped;
    let mut command = Command::new(std::env::current_exe().expect("this program"));
    command.args(["--exact", "--ignored", "--nocapture"]);
    command.arg("attach::server::tests::foreground_process");
    command.env(STATE, &setup.state).env(SCRIPT, script);
    command.stdin(pipe()).stdout(pipe()).stderr(pipe());
    command.spawn().expect("start")
}

/// A shell waits for what it runs before it takes notice of SIGINT, and that can take long.
#[test]
fn an_interrupt_ends_the_setup_at_once() {
    let setup = Setup::new("setup-interrupt");
    let up = setup.state.join("up");
    let process = in_the_foreground(&setup, &["touch up; sleep 60", "touch agent"].join(NEXT));
    setup.wait_for("the step runs", || up.exists());
    let start = Instant::now();
    kill_process(rustix::process::Pid::from_child(&process), Signal::INT).expect("signal");
    let output = process.wait_with_output().expect("wait");
    assert!(start.elapsed() < Duration::from_secs(9), "{:?}", start.elapsed());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("stopped during its setup (step-0)"), "{err}");
    assert!(!setup.state.join("agent").exists());
}

/// What reads the agent's output gets nothing else, and what the agent shall read is still there.
#[test]
fn a_setup_without_a_terminal_leaves_the_pipes_to_the_agent() {
    let setup = Setup::new("setup-pipe");
    let script = ["cat; echo step; echo error >&2", "read -r line; echo \"agent $line\""].join(NEXT);
    let mut process = in_the_foreground(&setup, &script);
    let mut stdin = process.stdin.take().expect("stdin");
    stdin.write_all(b"input\n").expect("write");
    let output = process.wait_with_output().expect("wait");
    let [out, err] = [output.stdout, output.stderr].map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    assert!(output.status.success(), "{out}\n{err}");
    assert!(out.contains("agent input\n"), "{out}\n{err}");
    assert!(!out.contains("step") && !out.contains("error"), "{out}");
    // These come over two pipes, in any order.
    let said = err.split("step-0 in the VM\n").nth(1).expect("what comes next");
    assert!(said.contains("step\n") && said.contains("error\n"), "{err}");
}
