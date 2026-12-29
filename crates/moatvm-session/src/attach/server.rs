//! The side of a session that others can talk to: the terminals that show the agent, one after the other, and commands
//! such as `moat ls`. The agent runs in this process, whether anybody is connected or not.
//!
//! Whoever is let in can do what the user can do anyway: use the user's own session. No path, command or environment comes
//! from there. See `docs/attach.md`.

use std::collections::VecDeque;
use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use moatvm_policy::Rule;
use moatvm_proto::frame::{self, Kind, MAX_DATA};
use moatvm_proto::host::{Dial, Event as Output, Guest};
use moatvm_proto::{Exec, Exit, WinSize};
use moatvm_proxy::Questions;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Signal, geteuid, getpid, kill_process, setsid};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::attach::outbox::Outbox;
use crate::attach::wire::{self, AnyOpen, Control, Event, Info, Op, Open, Start, State, Usage, VERSION};
use crate::state::label::Label;
use crate::terminal::screen::{Screen, clamp};
use crate::terminal::signals::{Goodbye, Signals};
use crate::{Error, Result, state};

/// How long a terminal may take nothing before the agent goes on without it.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// How long a new connection may take to say what it wants.
const OPENING: Duration = Duration::from_secs(5);
/// How much input waits for an agent that does not read. It is more than somebody pastes, because after that nothing of
/// the terminal is read any more, not even that the agent shall be stopped.
const MAX_INPUT: usize = 4 << 20;
/// How often somebody who waits to pass on input looks whether the terminal is still there.
const INPUT_PAUSE: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 50_000_000,
};
const MAX_CONNECTIONS: usize = 64;
const CTRL_C: u8 = 3;

/// What of a session can be reached from outside, and through which it speaks to the user.
pub struct Server {
    shared: Arc<Shared>,
    /// Whether this process belongs to nobody's terminal.
    background: bool,
    /// Whether there is a person at the terminal it was started from.
    watched: bool,
    listener: Mutex<Option<Listener>>,
}

struct Listener {
    path: PathBuf,
    /// Closing it ends the thread.
    wake: UnixStream,
    thread: JoinHandle<()>,
}

struct Shared {
    inner: Mutex<Inner>,
    started: Instant,
    connections: AtomicUsize,
    /// Held while the guest is told the size of the terminal, so that the last thing it hears is the last size.
    resizing: Mutex<()>,
}

type Resize = Arc<dyn Fn(WinSize) + Send + Sync>;
type Connect = Arc<dyn Fn() -> io::Result<UnixStream> + Send + Sync>;
/// Adds a rule to the user's policy.
type Remember = Arc<dyn Fn(&Rule) -> Result<()> + Send + Sync>;

struct Inner {
    phase: Phase,
    session: About,
    /// Connects with the VM while there is one.
    connect: Option<Connect>,
    /// The agent's terminal while the agent runs, if it has one. The steps of the setup have it before.
    terminal: Option<Terminal>,
    /// What the VM takes, and how much memory it has.
    usage: Option<Arc<(moatvm_vm::Usage, u64)>>,
    /// What the proxy wants to know from the user, and what to do with the rules that come out of it.
    questions: Option<(Arc<Questions>, Remember)>,
    /// What the user gets to know when the agent does not have the terminal any more.
    remarks: Vec<String>,
    /// What [`Start`] says: the size of the user's terminal so far, and what kind it is.
    size: WinSize,
    environment: Vec<(String, String)>,
    /// The terminal the session was started from, until the agent runs.
    first: Option<Arc<Outbox>>,
    /// Whether that one only waits until the agent runs, and does not show it.
    detached: bool,
    /// Everybody who gets to know how the session goes on.
    followers: Vec<Arc<Outbox>>,
    /// Keeps what the session says, for when nobody is there.
    words: Option<File>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Starting,
    Running,
    Ending,
    /// The session has said its last word.
    Over,
}

/// What does not change in [`Info`].
#[derive(Clone, Default)]
pub(crate) struct About {
    pub name: String,
    pub label: Option<Label>,
    pub agent: String,
    pub repository: PathBuf,
    pub base: String,
    pub object_format: String,
    pub exec: Exec,
}

impl About {
    /// The message that the agent runs.
    fn started(&self) -> Vec<u8> {
        wire::encode(&Event::Started {
            session: self.name.clone(),
            label: self.label.clone(),
        })
    }
}

struct Terminal {
    screen: Screen,
    /// The connection to the terminal it is shown on.
    attached: Option<Arc<Outbox>>,
    input: Arc<Input>,
    resize: Resize,
    /// Whether a program has it just now. Between two steps of the setup nobody does.
    in_use: bool,
}

/// What was typed and waits for the agent.
#[derive(Default)]
struct Input {
    /// And whether the agent has ended.
    queue: Mutex<(VecDeque<u8>, bool)>,
    changed: Condvar,
}

impl Input {
    fn lock(&self) -> MutexGuard<'_, (VecDeque<u8>, bool)> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns false if there is no room.
    fn push(&self, bytes: &[u8]) -> bool {
        let (queue, _) = &mut *self.lock();
        if queue.len() >= MAX_INPUT {
            return false;
        }
        queue.extend(bytes);
        self.changed.notify_all();
        true
    }

    /// Waits for something. Returns `None` when the agent has ended.
    fn next(&self) -> Option<Vec<u8>> {
        let waiting = |(queue, ended): &mut (VecDeque<u8>, bool)| queue.is_empty() && !*ended;
        let mut state = self
            .changed
            .wait_while(self.lock(), waiting)
            .unwrap_or_else(PoisonError::into_inner);
        let (queue, ended) = &mut *state;
        let some = queue.len().min(MAX_DATA);
        (!*ended).then(|| queue.drain(..some).collect())
    }

    fn end(&self) {
        self.lock().1 = true;
        self.changed.notify_all();
    }
}

impl Server {
    /// For a session that runs in the terminal, the pipe or the job it was started in.
    pub fn foreground() -> Self {
        Self::new(false, false, WinSize { rows: 24, cols: 80 }, Vec::new())
    }

    /// For a session process of its own, which [`crate::client::start`] has started: takes the connection to the terminal from
    /// standard input. Also returns what the session shall do.
    pub fn background<T: Serialize + DeserializeOwned>() -> Result<(Self, T)> {
        let failed = |e| Error::io("start the session process", e);
        let stream = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().map_err(failed)?);
        let null = File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .map_err(failed)?;
        rustix::stdio::dup2_stdin(&null).map_err(|e| failed(e.into()))?;
        let start: Start<T> = frame::receive(&stream).map_err(|e| failed(io::Error::other(e.to_string())))?;
        // From now on the terminal, its window and its shell can go.
        setsid().map_err(|e| failed(e.into()))?;

        let server = Self::new(true, start.watched, start.size, start.terminal);
        let outbox = Outbox::start(stream, Some(PATIENCE)).map_err(failed)?;
        let mut inner = server.shared.lock();
        inner.first = Some(Arc::clone(&outbox));
        inner.detached = start.detached;
        inner.followers.push(Arc::clone(&outbox));
        drop(inner);
        let shared = Arc::clone(&server.shared);
        thread::spawn(move || shared.listen_to(&outbox));
        Ok((server, start.request))
    }

    fn new(background: bool, watched: bool, size: WinSize, environment: Vec<(String, String)>) -> Self {
        Self {
            shared: Arc::new(Shared {
                inner: Mutex::new(Inner {
                    phase: Phase::Starting,
                    session: About::default(),
                    connect: None,
                    terminal: None,
                    usage: None,
                    questions: None,
                    remarks: Vec::new(),
                    size: clamp(size),
                    environment,
                    first: None,
                    detached: false,
                    followers: Vec::new(),
                    words: None,
                }),
                started: Instant::now(),
                connections: AtomicUsize::new(0),
                resizing: Mutex::new(()),
            }),
            background,
            watched,
            listener: Mutex::new(None),
        }
    }

    /// Whether the agent gets a terminal that others can attach to.
    pub fn has_terminal(&self) -> bool {
        self.background
    }

    /// Whether somebody is there to answer while the session starts. Later somebody can attach.
    pub(crate) fn is_watched(&self) -> bool {
        self.watched
    }

    /// Lets others in, at `path`. `words` is a new file for what the session says.
    pub(crate) fn open(&self, path: &Path, words: File, session: About) -> Result<()> {
        let failed = |e| Error::io(&format!("listen at {}", path.display()), e);
        if self.background {
            // The terminal can close now. What goes wrong unexpectedly still leaves a trace.
            rustix::stdio::dup2_stdout(&words).map_err(|e| failed(e.into()))?;
            rustix::stdio::dup2_stderr(&words).map_err(|e| failed(e.into()))?;
        }
        let mut inner = self.shared.lock();
        inner.session = session;
        inner.words = Some(words);
        drop(inner);

        // Nobody else can put something in this directory, so the path is what it seems.
        let listener = state::with_address(path, |path| UnixListener::bind(path)).map_err(failed)?;
        fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(failed)?;
        let (wake, woken) = UnixStream::pair().map_err(failed)?;
        let (shared, uid) = (Arc::clone(&self.shared), geteuid().as_raw());
        let thread = thread::spawn(move || shared.accept(&listener, &woken, uid));
        *self.listener.lock().unwrap_or_else(PoisonError::into_inner) = Some(Listener {
            path: path.to_owned(),
            wake,
            thread,
        });
        Ok(())
    }

    /// The VM can be used from now on, with programs that run as `exec` does.
    pub(crate) fn connect(&self, exec: &Exec, connect: Connect) {
        let mut inner = self.shared.lock();
        // The arguments are the agent's, and can be long.
        inner.session.exec = Exec {
            args: Vec::new(),
            ..exec.clone()
        };
        inner.connect = Some(connect);
    }

    /// The VM runs, and this says what it takes of its memory of so many bytes and of the CPUs.
    pub(crate) fn measure(&self, usage: moatvm_vm::Usage, memory_size: u64) {
        self.shared.lock().usage = Some(Arc::new((usage, memory_size)));
    }

    /// From now on whoever sees the agent is asked these questions.
    pub(crate) fn ask(&self, questions: Arc<Questions>, remember: Remember) {
        self.shared.lock().questions = Some((questions, remember));
    }

    /// Shows which questions are open now.
    pub(crate) fn show_questions(&self) {
        self.shared.lock().show_questions();
    }

    /// The VM is about to go away.
    pub(crate) fn disconnect(&self) {
        let mut inner = self.shared.lock();
        inner.phase = Phase::Ending;
        inner.connect = None;
    }

    /// Tells the user something: whoever is connected, and the file for those who come later.
    pub fn say(&self, text: &str) {
        self.tell(text, &Event::Say { text: text.to_owned() });
    }

    /// Tells the user what takes time now, while the session starts.
    pub fn step(&self, text: &str) {
        self.tell(text, &Event::Step { text: text.to_owned() });
    }

    /// Nothing takes time any more. That is only something to see, so there are no words for it.
    pub fn step_done(&self) {
        self.tell("", &Event::StepDone);
    }

    /// Tells the user why the session has failed.
    pub fn fail(&self, text: &str) {
        self.tell(text, &Event::Failed { text: text.to_owned() });
    }

    fn tell(&self, text: &str, event: &Event) {
        let mut inner = self.shared.lock();
        for line in text.lines() {
            if let Some(words) = &mut inner.words {
                let _ = writeln!(words, "{line}");
            }
            if !self.background {
                // Not eprintln!, which panics when the terminal is gone. The result still has to be fetched then.
                let _ = writeln!(io::stderr(), "moat: {line}");
            }
        }
        let event = wire::encode(event);
        for follower in &inner.followers {
            follower.push(event.clone());
        }
    }

    /// Tells the user which program comes next. If the last one had the terminal, this goes below what it has printed.
    pub(crate) fn announce(&self, text: &str) {
        let mut inner = self.shared.lock();
        if inner.terminal.is_none() {
            drop(inner);
            return self.say(text);
        }
        for line in text.lines() {
            if let Some(words) = &mut inner.words {
                let _ = writeln!(words, "{line}");
            }
        }
        drop(inner);
        for line in text.lines() {
            self.shared.show(format!("moat: {line}\r\n").as_bytes());
        }
    }

    /// Ends the session as `moat stop` does, unless it is about to end anyway. `why` is for the user.
    pub(crate) fn stop(&self, why: &str) {
        if matches!(self.shared.lock().phase, Phase::Starting | Phase::Running) {
            self.say(why);
            self.shared.terminate();
        }
    }

    /// The agent runs in the foreground, or the setup does.
    pub(crate) fn runs(&self) {
        self.shared.lock().phase = Phase::Running;
    }

    /// Runs the agent until it ends, on a terminal that exists only here and is shown to whoever attaches.
    pub(crate) fn run_agent<D: Dial + Send + Sync + 'static>(
        &self,
        guest: &Arc<Guest<D>>,
        exec: &Exec,
        signals: &Signals,
    ) -> Result<Exit> {
        let result = self.run_on_terminal(guest, exec, signals, "the agent");
        signals.unwatch();
        self.end_terminal();
        result
    }

    /// Nothing runs on the session's terminal any more, so whoever sees it gets their own back.
    pub(crate) fn end_terminal(&self) {
        for remark in self.shared.end() {
            self.say(&remark);
        }
    }

    /// Runs a step of the setup until it ends, on the terminal that the agent gets later.
    pub(crate) fn run_step<D: Dial + Send + Sync + 'static>(
        &self,
        guest: &Arc<Guest<D>>,
        exec: &Exec,
        signals: &Signals,
    ) -> Result<Exit> {
        let result = self.run_on_terminal(guest, exec, signals, "the setup");
        self.shared.settle();
        result
    }

    /// Runs a program on the terminal of the session until it ends. The first one makes the terminal. It stays for the
    /// next one, and the signals are still for the program that has ended. `what` is the program in words.
    fn run_on_terminal<D: Dial + Send + Sync + 'static>(
        &self,
        guest: &Arc<Guest<D>>,
        exec: &Exec,
        signals: &Signals,
        what: &str,
    ) -> Result<Exit> {
        let failed = |e: moatvm_proto::Error| Error::Guest(format!("run {what}: {e}"));
        // Whatever directory this was started in can be removed or unmounted now.
        let _ = std::env::set_current_dir("/");
        let mut exec = exec.clone();
        let size = {
            let inner = self.shared.lock();
            exec.env.extend(inner.environment.iter().cloned());
            inner
                .terminal
                .as_ref()
                .map_or(inner.size, |terminal| terminal.screen.size())
        };
        exec.tty = Some(size);
        let process = guest.exec(&exec).map_err(failed)?;
        let (id, mut output, mut stdin) = (process.id, process.output, process.stdin);
        signals.watch(Arc::clone(guest), id, output.closer().map_err(failed)?);

        let input = Arc::new(Input::default());
        let typed = Arc::clone(&input);
        // It can hang in there while the agent does not read, until the connection is closed.
        let writer = thread::spawn(move || while typed.next().is_some_and(|bytes| stdin.write_all(&bytes).is_ok()) {});
        let resize: Resize = {
            let guest = Arc::clone(guest);
            Arc::new(move |size| {
                let _ = guest.resize(id, size);
            })
        };
        self.shared.begin(size, Arc::clone(&input), resize);

        let result = loop {
            match output.next() {
                Ok(Output::Stdout(bytes) | Output::Stderr(bytes)) => self.shared.show(&bytes),
                Ok(Output::Exit(exit)) => break Ok(exit),
                Err(_) if signals.gave_up() => {
                    break Err(Error::Guest(format!("{what} did not end, not even when it was killed")));
                }
                Err(e) => break Err(failed(e)),
            }
        };
        input.end();
        drop(output);
        let _ = writer.join();
        result
    }

    /// For [`Signals`]: what to do if a signal ends the whole session.
    pub(crate) fn goodbye(self: &Arc<Self>) -> Goodbye {
        let server = Arc::clone(self);
        Box::new(move |code| {
            server.say("the session was ended by a signal");
            server.end(code);
        })
    }

    /// The session is over: tells everybody who is connected the exit code, and lets nobody in any more.
    pub fn end(&self, code: u8) {
        let listener = self.listener.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(Listener { path, wake, thread }) = listener {
            drop(wake);
            let _ = thread.join();
            let _ = fs::remove_file(path);
        }
        let followers = {
            let mut inner = self.shared.lock();
            inner.phase = Phase::Over;
            std::mem::take(&mut inner.followers)
        };
        let exit = wire::encode(&Exit { code, signal: None });
        for follower in &followers {
            follower.push(exit.clone());
            follower.close();
        }
        for follower in &followers {
            follower.wait_until_sent();
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A program has started, on a terminal of this size. If it is the first one, whoever started the session sees it now.
    fn begin(&self, started_with: WinSize, input: Arc<Input>, resize: Resize) {
        let mut inner = self.lock();
        inner.phase = Phase::Running;
        // The size can have changed since then.
        if let Some(terminal) = &mut inner.terminal {
            terminal.input = input;
            terminal.resize = resize;
            terminal.in_use = true;
            let changed = terminal.screen.size() != started_with;
            drop(inner);
            if changed {
                self.tell_size(false);
            }
            return;
        }
        let size = inner.size;
        let changed = size != started_with;
        let mut terminal = Terminal {
            screen: Screen::new(size),
            attached: None,
            input,
            resize,
            in_use: true,
        };
        if let Some(outbox) = inner.first.take() {
            if inner.detached {
                outbox.push(inner.session.started());
            } else {
                terminal.show_on(outbox, &inner.session);
            }
        }
        inner.terminal = Some(terminal);
        inner.show_questions();
        drop(inner);
        if changed {
            self.tell_size(false);
        }
    }

    /// Tells the guest the size of the terminal. With `again` the agent notices it even if it is the same, and draws
    /// everything.
    fn tell_size(&self, again: bool) {
        let _one = self.resizing.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((resize, size)) = self
            .lock()
            .terminal
            .as_ref()
            .map(|terminal| (Arc::clone(&terminal.resize), terminal.screen.size()))
        else {
            return;
        };
        if again {
            let rows = size.rows.saturating_sub(1).max(1);
            resize(WinSize { rows, ..size });
        }
        resize(size);
    }

    /// A program has ended, and another one comes: see [`Screen::settle`].
    fn settle(&self) {
        let mut inner = self.lock();
        let Some(terminal) = &mut inner.terminal else { return };
        terminal.in_use = false;
        let mut out = Vec::new();
        terminal.screen.settle(&mut out);
        if let Some(outbox) = &terminal.attached {
            outbox.push_data(&out);
        }
    }

    /// The agent has ended. Returns what the user has to know now.
    fn end(&self) -> Vec<String> {
        let mut inner = self.lock();
        inner.phase = Phase::Ending;
        if let Some(Terminal {
            screen,
            attached: Some(attached),
            ..
        }) = inner.terminal.take()
        {
            if !screen.is_at_line_start() {
                attached.push_data(b"\r\n");
            }
            attached.push(wire::encode(&Event::Ended));
        }
        std::mem::take(&mut inner.remarks)
    }

    /// Output of the agent.
    fn show(&self, bytes: &[u8]) {
        let (outbox, followed) = {
            let mut inner = self.lock();
            let Some(terminal) = &mut inner.terminal else { return };
            let mut out = Vec::new();
            let followed = terminal.screen.push(bytes, &mut out);
            let outbox = terminal.attached.clone();
            if let Some(outbox) = &outbox {
                outbox.push_data(&out);
            }
            (outbox, followed)
        };
        if !followed {
            self.tell_size(true);
        }
        // Without the lock: the terminal can still be attached somewhere else meanwhile.
        if let Some(outbox) = outbox {
            outbox.wait_for_space();
        }
    }

    fn accept(self: &Arc<Self>, listener: &UnixListener, woken: &UnixStream, uid: u32) {
        loop {
            let (listening, waking) = (listener.as_fd(), woken.as_fd());
            let mut ready = [
                PollFd::new(&listening, PollFlags::IN),
                PollFd::new(&waking, PollFlags::IN),
            ];
            match poll(&mut ready, None) {
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return,
                Ok(_) if !ready[1].revents().is_empty() => return,
                Ok(_) => {}
            }
            match listener.accept() {
                Ok((stream, _)) if is_user(&stream, uid) => {
                    if self.connections.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
                        self.connections.fetch_sub(1, Ordering::Relaxed);
                        continue;
                    }
                    let shared = Arc::clone(self);
                    thread::spawn(move || {
                        // If it fails, the other side has gone or makes no sense. Nobody else cares.
                        let _ = shared.serve(stream);
                        shared.connections.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Ok(_) => {}
                // Such as too many open files. That can pass.
                Err(_) => thread::sleep(Duration::from_millis(100)),
            }
        }
    }

    /// One connection.
    fn serve(&self, stream: UnixStream) -> std::result::Result<(), moatvm_proto::Error> {
        stream.set_read_timeout(Some(OPENING))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        let refuse = |message: String| frame::send(&stream, &Event::Error { message });
        let first = frame::read(&stream)?.ok_or(moatvm_proto::Error::Closed)?;
        match serde_json::from_slice::<AnyOpen>(&first.payload) {
            Ok(AnyOpen { version: VERSION }) => {}
            Ok(_) => {
                return refuse(
                    "the session was started by another version of moat, which has to be used for it".to_owned(),
                );
            }
            Err(_) => return Err(moatvm_proto::Error::Malformed(first.kind)),
        }
        match frame::decode::<Open>(&first)?.op {
            Op::Info => frame::send(&stream, &Event::Info(Box::new(self.info()))),
            Op::Dial => {
                let connect = self.lock().connect.clone();
                match connect.map(|connect| connect()) {
                    Some(Ok(guest)) => {
                        frame::send(&stream, &Event::Dialed)?;
                        Ok(wire::send_stream(&stream, &guest)?)
                    }
                    Some(Err(e)) => refuse(format!("connect with the VM: {e}")),
                    None => refuse("the VM is not running yet, or it has just ended".to_owned()),
                }
            }
            Op::Attach { size } => {
                let refused = {
                    let inner = self.lock();
                    let name = &inner.session.name;
                    match inner.phase {
                        Phase::Starting => Some(format!("the session {name} is still starting")),
                        Phase::Running if inner.terminal.is_none() => {
                            Some(format!("the session {name} was started without a terminal"))
                        }
                        _ => None,
                    }
                };
                if let Some(message) = refused {
                    return refuse(message);
                }
                stream.set_read_timeout(None)?;
                let outbox = Outbox::start(stream, Some(PATIENCE))?;
                self.attach(&outbox, clamp(size));
                self.listen_to(&outbox);
                Ok(())
            }
            Op::Stop => {
                stream.set_read_timeout(None)?;
                let outbox = Outbox::start(stream, Some(PATIENCE))?;
                self.follow(&outbox);
                self.terminate();
                self.listen_to(&outbox);
                Ok(())
            }
        }
    }

    fn info(&self) -> Info {
        let inner = self.lock();
        let About {
            name,
            label,
            agent,
            repository,
            base,
            object_format,
            exec,
        } = inner.session.clone();
        let state = match (inner.phase, &inner.terminal) {
            (Phase::Starting, _) => State::Starting,
            (Phase::Running, None) => State::Running,
            (Phase::Running, Some(terminal)) if terminal.attached.is_some() => State::Attached,
            (Phase::Running, Some(_)) => State::Detached,
            (Phase::Ending | Phase::Over, _) => State::Ending,
        };
        let questions = inner.questions.as_ref();
        let questions = questions.map_or(0, |(questions, _)| questions.open().len());
        let usage = inner.usage.clone();
        // The kernel may take a while to count, and the agent goes on meanwhile.
        drop(inner);
        let usage = usage.and_then(|usage| {
            let (usage, memory_size) = &*usage;
            let reading = usage.read().ok()?;
            Some(Usage {
                cpu: reading.cpu,
                at: self.started.elapsed(),
                memory: reading.memory,
                memory_size: *memory_size,
            })
        });
        Info {
            name,
            label,
            agent,
            state,
            questions,
            seconds: self.started.elapsed().as_secs(),
            repository,
            base,
            object_format,
            exec,
            usage,
        }
    }

    fn attach(&self, outbox: &Arc<Outbox>, size: WinSize) {
        self.follow(outbox);
        let mut inner = self.lock();
        let Inner {
            session,
            terminal,
            followers,
            ..
        } = &mut *inner;
        let Some(terminal) = terminal else {
            // It has ended just now. How its work gets back is still to come.
            outbox.push(wire::encode(&Event::Ended));
            return;
        };
        if let Some(before) = terminal.attached.take() {
            before.push(wire::encode(&Event::Detached {
                why: "the session is shown somewhere else now".to_owned(),
            }));
            before.close();
            followers.retain(|follower| !Arc::ptr_eq(follower, &before));
        }
        terminal.screen.resize(size);
        terminal.show_on(Arc::clone(outbox), session);
        inner.show_questions();
        drop(inner);
        self.tell_size(false);
    }

    /// From now on this connection gets to know what the session says.
    fn follow(&self, outbox: &Arc<Outbox>) {
        let mut inner = self.lock();
        if inner.phase == Phase::Over {
            // Too late: everybody has been told, and this process is about to end.
            outbox.close();
        } else {
            inner.followers.push(Arc::clone(outbox));
        }
    }

    /// Reads what comes from a connection until it ends.
    fn listen_to(&self, outbox: &Arc<Outbox>) {
        while let Ok(Some(frame)) = frame::read(outbox.stream()) {
            match frame.kind {
                Kind::Data => self.type_in(outbox, &frame.payload),
                Kind::Request => match frame::decode(&frame) {
                    Ok(control) => self.control(outbox, control),
                    Err(_) => break,
                },
                _ => break,
            }
        }
        outbox.give_up();
        let mut inner = self.lock();
        inner.followers.retain(|follower| !Arc::ptr_eq(follower, outbox));
        if let Some(terminal) = &mut inner.terminal
            && terminal.is_on(outbox)
        {
            terminal.attached = None;
        }
        // Nobody has seen the agent yet, so nobody would miss it.
        let first = inner.first.take_if(|first| Arc::ptr_eq(first, outbox)).is_some();
        if first && inner.phase == Phase::Starting {
            drop(inner);
            self.terminate();
        }
    }

    fn control(&self, outbox: &Arc<Outbox>, control: Control) {
        let mut inner = self.lock();
        if inner.first.as_ref().is_some_and(|first| Arc::ptr_eq(first, outbox))
            && let Control::Resize { size } = control
        {
            inner.size = clamp(size);
        }
        if control == Control::Stop {
            drop(inner);
            return self.terminate();
        }
        // A terminal that was displaced has nothing to say any more.
        let Some(terminal) = inner.terminal.as_mut().filter(|terminal| terminal.is_on(outbox)) else {
            return;
        };
        match control {
            Control::Resize { size } => {
                terminal.screen.resize(size);
                drop(inner);
                self.tell_size(false);
            }
            Control::Redraw => {
                outbox.push(wire::encode(&Event::Redraw));
                outbox.push_data(&terminal.screen.redraw(false));
                drop(inner);
                outbox.wait_for_space();
            }
            Control::Answer {
                question,
                request,
                answer,
            } => {
                let Some((questions, remember)) = inner.questions.clone() else {
                    return;
                };
                // Without the lock: a file is written.
                drop(inner);
                if let Some(rule) = questions.answer(question, request, answer) {
                    let remark = match remember(&rule) {
                        Ok(()) => format!(
                            "moat.toml has a new rule that allows {}. Commit it to keep it",
                            rule.host
                        ),
                        Err(e) => format!("{} was allowed only for this session: {e}", rule.host),
                    };
                    self.lock().remarks.push(remark);
                }
            }
            Control::Stop => {}
        }
    }

    /// What was typed goes to the agent. This waits while there is no room, but not if the terminal goes away.
    fn type_in(&self, outbox: &Arc<Outbox>, bytes: &[u8]) {
        loop {
            let input = match &self.lock().terminal {
                Some(terminal) if terminal.is_on(outbox) => terminal.in_use.then(|| Arc::clone(&terminal.input)),
                _ => return,
            };
            let Some(input) = input else {
                // No program would get the signal that the terminal makes of this key.
                if bytes.contains(&CTRL_C) {
                    self.terminate();
                }
                return;
            };
            if input.push(bytes) {
                return;
            }
            let stream = outbox.stream().as_fd();
            // Only that the other side has closed is reported without being asked for.
            let mut gone = [PollFd::new(&stream, PollFlags::empty())];
            if poll(&mut gone, Some(&INPUT_PAUSE)).is_ok_and(|ready| ready > 0) {
                return;
            }
        }
    }

    /// Ends the session as a SIGTERM from outside does: [`Signals`] knows how far it is.
    fn terminate(&self) {
        if matches!(self.lock().phase, Phase::Starting | Phase::Running) {
            let _ = kill_process(getpid(), Signal::TERM);
        }
    }
}

impl Inner {
    /// Tells the terminal that shows the agent which questions are open.
    fn show_questions(&self) {
        if let Some((questions, _)) = &self.questions
            && let Some(Terminal {
                attached: Some(attached),
                ..
            }) = &self.terminal
        {
            attached.push(wire::encode(&Event::Questions { open: questions.open() }));
        }
    }
}

impl Terminal {
    fn is_on(&self, outbox: &Arc<Outbox>) -> bool {
        self.attached
            .as_ref()
            .is_some_and(|attached| Arc::ptr_eq(attached, outbox))
    }

    fn show_on(&mut self, outbox: Arc<Outbox>, session: &About) {
        outbox.push(session.started());
        outbox.push_data(&self.screen.redraw(true));
        self.attached = Some(outbox);
    }
}

/// Whether the process at the other end belongs to the user, or to root. The mode of the socket says the same, but only
/// from the moment on at which it is set.
#[cfg(target_os = "linux")]
fn is_user(stream: &UnixStream, uid: u32) -> bool {
    rustix::net::sockopt::socket_peercred(stream).is_ok_and(|peer| peer.uid.is_root() || peer.uid.as_raw() == uid)
}

#[cfg(target_os = "macos")]
fn is_user(stream: &UnixStream, uid: u32) -> bool {
    nix::unistd::getpeereid(stream).is_ok_and(|(peer, _)| peer.is_root() || peer.as_raw() == uid)
}

/// There are no sessions on other systems.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn is_user(_: &UnixStream, _: u32) -> bool {
    false
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests;
