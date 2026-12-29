//! What signals to the session process mean, depending on how far the session is.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use moatvm_proto::host::{Closer, Dial, Guest};
use tokio::runtime::Handle;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep_until};

use crate::{Error, Result, terminal, user, workspace};

/// How long the agent may take to end after it was asked to.
const GRACE: Duration = Duration::from_secs(10);
/// How long the guest may take to say that the agent has ended, after it was told to kill it. A guest that is out of
/// memory needs a while.
const LAST_GRACE: Duration = Duration::from_secs(30);
/// The exit code that others get to know if the user gives up the agent's work. It is not the agent's: Moat has failed.
const GIVEN_UP: u8 = 125;
const SIGHUP: u32 = 1;
const SIGINT: u8 = 2;
const SIGKILL: u8 = 9;
const SIGTERM: u8 = 15;

/// Receives the signals of this process while it exists.
pub(crate) struct Signals {
    shared: Arc<Shared>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

pub(crate) type Goodbye = Box<dyn Fn(u8) + Send + Sync>;

struct Shared {
    phase: Mutex<Phase>,
    /// What has to be removed if this process ends at once. The VM's watchdog takes care of the rest.
    cleanup: Mutex<Vec<PathBuf>>,
    /// Called before that, with the exit code or [`GIVEN_UP`].
    goodbye: Option<Goodbye>,
    /// [`GRACE`] and [`LAST_GRACE`], except in tests.
    graces: (Duration, Duration),
    /// Whether the connection to the agent was closed because the guest did not say that it has ended.
    gave_up: AtomicBool,
    /// Whether a program in the guest got a signal that asks it to end.
    passed_on: AtomicBool,
    /// Whether the programs are steps of the setup, for which SIGINT is the same as SIGTERM.
    setup: AtomicBool,
}

enum Phase {
    /// The VM starts, or the next step of the setup. A signal ends everything.
    Starting,
    /// The agent runs, or a step of the setup. It gets the signals.
    Agent(Box<dyn Fn(Action) + Send>),
    /// The result is on its way. The first signal is a question, the second an answer.
    Finishing { asked: bool },
    /// The agent's work is here, but not yet in the user's repository, and something less important is on its way. The
    /// first signal gives that up.
    Optional(Box<dyn Fn() + Send>),
}

#[derive(Clone, Copy)]
enum Action {
    Send(u8),
    Resize,
    /// Do not wait for the guest any longer.
    Close,
}

impl Signals {
    /// If a signal ends this process at once, `cleanup` is removed and `goodbye` called before.
    pub fn start(runtime: &Handle, cleanup: &[&Path], goodbye: Option<Goodbye>) -> Result<Self> {
        Self::start_with(runtime, cleanup, goodbye, (GRACE, LAST_GRACE))
    }

    pub(crate) fn start_with(
        runtime: &Handle,
        cleanup: &[&Path],
        goodbye: Option<Goodbye>,
        graces: (Duration, Duration),
    ) -> Result<Self> {
        let _context = runtime.enter();
        let on = |kind| signal(kind).map_err(|e| Error::io("receive signals", e));
        let (interrupt, terminate, hangup, resize) = (
            on(SignalKind::interrupt())?,
            on(SignalKind::terminate())?,
            // `nohup` wants it to be ignored.
            if ignored(SIGHUP) {
                None
            } else {
                Some(on(SignalKind::hangup())?)
            },
            on(SignalKind::window_change())?,
        );
        let shared = Arc::new(Shared {
            phase: Mutex::new(Phase::Starting),
            cleanup: Mutex::new(cleanup.iter().map(|&path| path.to_owned()).collect()),
            goodbye,
            graces,
            gave_up: AtomicBool::new(false),
            passed_on: AtomicBool::new(false),
            setup: AtomicBool::new(false),
        });
        let (stop, stopped) = oneshot::channel();
        let (runtime, state) = (runtime.clone(), Arc::clone(&shared));
        // A thread of its own, because telling the guest something can block.
        let thread =
            std::thread::spawn(move || runtime.block_on(state.serve(interrupt, terminate, hangup, resize, stopped)));
        Ok(Self {
            shared,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// Something else has to be removed if a signal ends this process at once. Does not return if one does that already.
    pub fn also_remove(&self, path: PathBuf) {
        let mut cleanup = self.shared.cleanup.lock().unwrap_or_else(PoisonError::into_inner);
        cleanup.push(path);
    }

    /// From now on the signals are for this program in the guest. `connection` is the one it runs on.
    pub fn watch<D: Dial + Send + Sync + 'static>(&self, guest: Arc<Guest<D>>, process: u64, connection: Closer) {
        self.shared.set(Phase::Agent(Box::new(move |action| {
            // It may have ended just now.
            let _ = match action {
                Action::Send(number) => guest.signal(process, number),
                Action::Resize => guest.resize(process, terminal::size()),
                Action::Close => {
                    connection.close();
                    Ok(())
                }
            };
        })));
    }

    /// Whether the guest was asked to end the program and has not said that it did.
    pub fn gave_up(&self) -> bool {
        self.shared.gave_up.load(Ordering::Relaxed)
    }

    /// Whether the programs that come now are steps of the setup. SIGINT ends those, too: a shell would wait for what it
    /// runs, and unlike the agent they have no other use for it.
    pub fn set_up(&self, is_setup: bool) {
        self.shared.setup.store(is_setup, Ordering::Relaxed);
    }

    /// The program has ended, and it was not the agent yet. Returns whether it got a signal: that was meant for the
    /// session, whatever the program has made of it. One that comes from now on ends everything again.
    pub fn pause(&self) -> bool {
        self.shared.set(Phase::Starting);
        self.shared.passed_on.load(Ordering::Relaxed)
    }

    /// The program has ended.
    pub fn unwatch(&self) {
        self.shared.set(Phase::Finishing { asked: false });
    }

    /// What comes now can be given up without the agent's work: `give_up` does that. It ends with [`Signals::unwatch`].
    pub fn optional(&self, give_up: impl Fn() + Send + 'static) {
        self.shared.set(Phase::Optional(Box::new(give_up)));
    }
}

async fn receive(signal: &mut Option<Signal>) {
    match signal {
        Some(signal) => {
            signal.recv().await;
        }
        None => std::future::pending().await,
    }
}

/// Whether whoever has started this process wants it to ignore the signal.
#[cfg(target_os = "linux")]
fn ignored(number: u32) -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mask = status.lines().find_map(|line| line.strip_prefix("SigIgn:"));
    mask.and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & (1 << (number - 1)) != 0)
}

/// macOS tells only the process itself, through a call that is not safe. But a shell cannot catch a signal that was
/// ignored when it started, and it starts with what we ignore. So one of them says whether it has survived the signal.
#[cfg(not(target_os = "linux"))]
fn ignored(number: u32) -> bool {
    let script = r#"trap exit "$1"; kill -s "$1" $$; echo ignored"#;
    let output = std::process::Command::new("/bin/sh")
        .args(["-c", script, "moat", &number.to_string()])
        .stderr(std::process::Stdio::null())
        .output();
    output.is_ok_and(|output| output.stdout.starts_with(b"ignored"))
}

impl Drop for Signals {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Shared {
    fn set(&self, phase: Phase) {
        *self.phase.lock().unwrap_or_else(PoisonError::into_inner) = phase;
    }

    async fn serve(
        &self,
        mut interrupt: Signal,
        mut terminate: Signal,
        mut hangup: Option<Signal>,
        mut resize: Signal,
        mut stopped: oneshot::Receiver<()>,
    ) {
        // What comes next if the agent was asked to end and does not: it is killed, then nobody waits for it any longer.
        let mut next = None;
        loop {
            let (deadline, action) = next.unwrap_or_else(|| (Instant::now(), Action::Close));
            tokio::select! {
                _ = &mut stopped => return,
                _ = resize.recv() => self.act(Action::Resize),
                _ = interrupt.recv() => if self.runs_setup() {
                    self.end(&mut next);
                } else {
                    self.act(Action::Send(SIGINT));
                },
                _ = terminate.recv() => self.end(&mut next),
                () = receive(&mut hangup) => self.end(&mut next),
                () = sleep_until(deadline), if next.is_some() => {
                    next = None;
                    if !matches!(*self.phase.lock().unwrap_or_else(PoisonError::into_inner), Phase::Agent(_)) {
                        continue;
                    }
                    if matches!(action, Action::Close) {
                        self.gave_up.store(true, Ordering::Relaxed);
                    } else {
                        next = Some((Instant::now() + self.graces.1, Action::Close));
                    }
                    self.act(action);
                }
            }
        }
    }

    /// Whether a step of the setup runs just now.
    fn runs_setup(&self) -> bool {
        let phase = self.phase.lock().unwrap_or_else(PoisonError::into_inner);
        matches!(*phase, Phase::Agent(_)) && self.setup.load(Ordering::Relaxed)
    }

    fn end(&self, next: &mut Option<(Instant, Action)>) {
        next.get_or_insert_with(|| (Instant::now() + self.graces.0, Action::Send(SIGKILL)));
        self.act(Action::Send(SIGTERM));
    }

    fn act(&self, action: Action) {
        let mut phase = self.phase.lock().unwrap_or_else(PoisonError::into_inner);
        let number = match (&mut *phase, &action) {
            (Phase::Agent(send), _) => {
                if matches!(action, Action::Send(_)) {
                    self.passed_on.store(true, Ordering::Relaxed);
                }
                return send(action);
            }
            (_, Action::Resize | Action::Close) => return,
            (Phase::Optional(give_up), _) => {
                give_up();
                *phase = Phase::Finishing { asked: false };
                let _ = writeln!(
                    io::stderr(),
                    "moat: giving up the files that are not in Git. The agent's work still comes back."
                );
                return;
            }
            (Phase::Finishing { asked: asked @ false }, _) => {
                *asked = true;
                // Not eprintln!, which panics when the terminal is gone.
                let _ = writeln!(
                    io::stderr(),
                    "moat: still fetching the agent's work. Interrupt again to give it up."
                );
                return;
            }
            (_, Action::Send(number)) => *number,
        };
        let given_up = matches!(*phase, Phase::Finishing { .. });
        user::stop_programs();
        // Kept until the end, so that nothing is added that nobody would remove.
        let cleanup = self.cleanup.lock().unwrap_or_else(PoisonError::into_inner);
        for path in &*cleanup {
            // Another thread may be putting files into a directory. Under another name it does not find it any more.
            let gone = path.with_extension("gone");
            workspace::remove(if std::fs::rename(path, &gone).is_ok() {
                &gone
            } else {
                path
            });
        }
        let code = 128 + number;
        if let Some(goodbye) = &self.goodbye {
            goodbye(if given_up { GIVEN_UP } else { code });
        }
        std::process::exit(i32::from(code));
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};

    use rustix::process::{Pid, Signal, kill_process};

    use super::*;

    const PHASE: &str = "MOAT_TEST_PHASE";

    #[test]
    #[ignore = "not a test, but a process for one"]
    fn signals_process() {
        let Ok(phase) = std::env::var(PHASE) else { return };
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let goodbye: Goodbye = Box::new(|code| println!("<{code}>"));
        let signals = Signals::start(runtime.handle(), &[], Some(goodbye)).expect("signals");
        if phase == "finishing" {
            signals.unwatch();
        } else if phase == "optional" {
            signals.optional(|| println!("<given up>"));
        }
        // As the directory of a VM that is just being made.
        let dir = directory(std::process::id());
        std::fs::create_dir(&dir).expect("create");
        signals.also_remove(dir.clone());
        println!("\nready");
        for number in 0..60_000 {
            let _ = std::fs::write(dir.join(number.to_string()), "");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn directory(process: u32) -> PathBuf {
        std::env::temp_dir().join(format!("moat-signals-{process}"))
    }

    #[test]
    fn what_a_signal_means_depends_on_the_phase() {
        // The phase, the signals, the exit code and what others get to know.
        for (phase, signals, code, told) in [
            ("starting", &[Signal::TERM][..], 143, "<143>"),
            ("finishing", &[Signal::INT, Signal::INT], 130, "<125>"),
            // Only the files at first, and then as above.
            (
                "optional",
                &[Signal::INT, Signal::INT, Signal::INT],
                130,
                "<given up>\n<125>",
            ),
            // Ignored, as with nohup.
            ("starting", &[Signal::HUP, Signal::TERM], 143, "<143>"),
        ] {
            let mut process = Command::new("sh")
                .args(["-c", r#"trap "" HUP; exec "$@""#, "sh"])
                .arg(std::env::current_exe().expect("this program"))
                .args([
                    "--exact",
                    "--ignored",
                    "--nocapture",
                    "terminal::signals::tests::signals_process",
                ])
                .env(PHASE, phase)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("start");
            let mut said = BufReader::new(process.stdout.take().expect("stdout"));
            let mut line = String::new();
            while line != "ready\n" {
                line.clear();
                assert!(said.read_line(&mut line).expect("read") > 0, "{phase}: it has ended");
            }
            for signal in signals {
                kill_process(Pid::from_child(&process), *signal).expect("kill");
                // Two at once would be one.
                std::thread::sleep(Duration::from_millis(300));
            }
            let mut rest = String::new();
            said.read_to_string(&mut rest).expect("read");
            let status = process.wait().expect("wait");
            assert_eq!((status.code(), status.signal()), (Some(code), None), "{phase}");
            assert!(rest.contains(told), "{phase}: {rest}");
            let dir = directory(process.id());
            assert!(
                !dir.exists() && !dir.with_extension("gone").exists(),
                "{phase}: {dir:?} is left"
            );
        }
    }
}
