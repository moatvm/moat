//! What signals to the session process mean, depending on how far the session is.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use moatvm_proto::host::{Dial, Guest};
use tokio::runtime::Handle;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep_until};

use crate::{Error, Result, terminal, workspace};

/// How long the agent may take to end after it was asked to.
const GRACE: Duration = Duration::from_secs(10);
const SIGINT: u8 = 2;
const SIGKILL: u8 = 9;
const SIGTERM: u8 = 15;

/// Receives the signals of this process while it exists.
pub(crate) struct Signals {
    shared: Arc<Shared>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

struct Shared {
    phase: Mutex<Phase>,
    /// What has to be removed if this process ends at once. The VM's watchdog takes care of the rest.
    cleanup: PathBuf,
}

enum Phase {
    /// The VM starts. A signal ends everything.
    Starting,
    /// The agent runs. It gets the signals.
    Agent(Box<dyn Fn(Action) + Send>),
    /// The result is on its way. The first signal is a question, the second an answer.
    Finishing { asked: bool },
}

enum Action {
    Send(u8),
    Resize,
}

impl Signals {
    pub fn start(runtime: &Handle, cleanup: &Path) -> Result<Self> {
        let _context = runtime.enter();
        let on = |kind| signal(kind).map_err(|e| Error::io("receive signals", e));
        let (interrupt, terminate, hangup, resize) = (
            on(SignalKind::interrupt())?,
            on(SignalKind::terminate())?,
            on(SignalKind::hangup())?,
            on(SignalKind::window_change())?,
        );
        let shared = Arc::new(Shared {
            phase: Mutex::new(Phase::Starting),
            cleanup: cleanup.to_owned(),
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

    /// From now on the signals are for this program in the guest.
    pub fn watch<D: Dial + Send + Sync + 'static>(&self, guest: Arc<Guest<D>>, process: u64) {
        self.shared.set(Phase::Agent(Box::new(move |action| {
            // It may have ended just now.
            let _ = match action {
                Action::Send(number) => guest.signal(process, number),
                Action::Resize => guest.resize(process, terminal::size()),
            };
        })));
    }

    /// The program has ended.
    pub fn unwatch(&self) {
        self.shared.set(Phase::Finishing { asked: false });
    }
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
        mut hangup: Signal,
        mut resize: Signal,
        mut stopped: oneshot::Receiver<()>,
    ) {
        // When the agent is killed, because it was asked to end and has not.
        let mut kill_at = None;
        loop {
            let deadline = kill_at.unwrap_or_else(Instant::now);
            tokio::select! {
                _ = &mut stopped => return,
                _ = resize.recv() => self.act(Action::Resize),
                _ = interrupt.recv() => self.act(Action::Send(SIGINT)),
                _ = terminate.recv() => self.end(&mut kill_at),
                _ = hangup.recv() => self.end(&mut kill_at),
                () = sleep_until(deadline), if kill_at.is_some() => {
                    kill_at = None;
                    if matches!(*self.phase.lock().unwrap_or_else(PoisonError::into_inner), Phase::Agent(_)) {
                        self.act(Action::Send(SIGKILL));
                    }
                }
            }
        }
    }

    fn end(&self, kill_at: &mut Option<Instant>) {
        self.act(Action::Send(SIGTERM));
        kill_at.get_or_insert_with(|| Instant::now() + GRACE);
    }

    fn act(&self, action: Action) {
        let mut phase = self.phase.lock().unwrap_or_else(PoisonError::into_inner);
        let number = match (&mut *phase, &action) {
            (Phase::Agent(send), _) => return send(action),
            (_, Action::Resize) => return,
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
        workspace::remove(&self.cleanup);
        std::process::exit(128 + i32::from(number));
    }
}
