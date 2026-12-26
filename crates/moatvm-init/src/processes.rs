//! The programs the host started, and every other process that ends up as a child of PID 1.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use moatvm_proto::{Exit, WinSize};
use nix::errno::Errno;
use nix::sys::signal::{self, Signal};
use nix::sys::wait::{self, Id, WaitPidFlag};
use nix::unistd::Pid;

use crate::sys;

/// Starts programs, tells how they ended, and reaps orphans. A process may have only one: it collects all children.
pub struct Processes {
    state: Mutex<State>,
    /// Signalled when a child was started and when the last one is gone.
    changed: Condvar,
}

#[derive(Default)]
struct State {
    running: HashMap<u64, Running>,
    last_id: u64,
    has_children: bool,
}

struct Running {
    pid: Pid,
    exited: Sender<Exit>,
    terminal: Option<File>,
}

/// A program that was started.
pub struct Started {
    pub id: u64,
    pub child: Child,
    /// Gets one message, when the program has ended.
    pub exited: Receiver<Exit>,
}

impl Processes {
    pub fn new() -> io::Result<Arc<Self>> {
        let processes = Arc::new(Self {
            state: Mutex::default(),
            changed: Condvar::new(),
        });
        let reaper = Arc::clone(&processes);
        thread::Builder::new()
            .name("reaper".into())
            .spawn(move || reaper.reap())?;
        Ok(processes)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a program. `terminal` is the host's end of its terminal, for [`Processes::resize`].
    pub fn spawn(&self, command: &mut Command, terminal: Option<File>) -> io::Result<Started> {
        // Nothing is reaped while the lock is held. So a program that ends at once is registered before it is
        // collected, and if the exec fails, std finds the child it waits for.
        let mut state = self.lock();
        let child = command.spawn()?;
        let (sender, exited) = mpsc::channel();
        state.last_id += 1;
        let id = state.last_id;
        let pid = Pid::from_raw(child.id().cast_signed());
        state.running.insert(
            id,
            Running {
                pid,
                exited: sender,
                terminal,
            },
        );
        state.has_children = true;
        self.changed.notify_all();
        Ok(Started { id, child, exited })
    }

    /// Sends a signal to the main process of a program.
    pub fn signal(&self, id: u64, signal: u8) -> Result<(), String> {
        let signal = Signal::try_from(i32::from(signal)).map_err(|_| format!("signal {signal} is not supported"))?;
        // As long as the program is registered, nobody has collected it and its pid cannot belong to another process.
        let state = self.lock();
        let running = state.running.get(&id).ok_or("the program has ended")?;
        signal::kill(running.pid, signal).map_err(|err| err.desc().to_owned())
    }

    /// Kills a program and its process group, if it still runs.
    pub fn kill(&self, id: u64) {
        let state = self.lock();
        if let Some(running) = state.running.get(&id) {
            let _ = signal::killpg(running.pid, Signal::SIGKILL);
        }
    }

    /// Changes the size of a program's terminal.
    pub fn resize(&self, id: u64, size: WinSize) -> Result<(), String> {
        let state = self.lock();
        let running = state.running.get(&id).ok_or("the program has ended")?;
        let terminal = running.terminal.as_ref().ok_or("the program has no terminal")?;
        sys::set_window_size(terminal, size).map_err(|err| err.to_string())
    }

    /// Waits until no child is left. For PID 1 that means no process at all. Returns whether it came to that.
    pub fn wait_all_gone(&self, timeout: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), timeout, |state| state.has_children)
            .unwrap_or_else(PoisonError::into_inner);
        !state.has_children
    }

    fn reap(&self) {
        loop {
            // Only waits: the child stays until it is collected under the lock.
            let waited = wait::waitid(Id::All, WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT);
            let mut state = self.lock();
            let no_children = loop {
                match sys::wait_any() {
                    Ok(Some((pid, status))) => state.ended(pid, status),
                    Ok(None) => break false,
                    Err(_) => break true,
                }
            };
            if no_children && waited == Err(Errno::ECHILD) {
                // Only a new child can end this: with none left there is nobody to leave an orphan.
                state.has_children = false;
                self.changed.notify_all();
                drop(
                    self.changed
                        .wait_while(state, |state| !state.has_children)
                        .unwrap_or_else(PoisonError::into_inner),
                );
            }
        }
    }
}

impl State {
    fn ended(&mut self, pid: i32, status: ExitStatus) {
        let id = self
            .running
            .iter()
            .find(|(_, running)| running.pid.as_raw() == pid)
            .map(|(id, _)| *id);
        if let Some(running) = id.and_then(|id| self.running.remove(&id)) {
            let _ = running.exited.send(exit(status));
        }
    }
}

fn exit(status: ExitStatus) -> Exit {
    let signal = status.signal().and_then(|signal| u8::try_from(signal).ok());
    let code = match signal {
        Some(signal) => signal.saturating_add(128),
        None => status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(u8::MAX),
    };
    Exit { code, signal }
}
