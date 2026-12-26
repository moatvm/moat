//! Notices when the guest has started again.
//!
//! On macOS a guest that reboots, or whose kernel panics, comes up again: nobody is told, and the connections with it stay
//! open without anybody at their other end. The session would wait for its agent for ever. So this asks `moat-init` from
//! time to time when it has started.
//!
//! That is not a countermeasure. Root in the VM can answer whatever it likes, and gains nothing: it is in the same VM
//! behind the same walls, and can also keep the session waiting by doing nothing.

#![cfg_attr(
    not(target_os = "macos"),
    allow(dead_code, reason = "Firecracker ends when the guest reboots")
)]

use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use moatvm_proto::host::{BootTimes, Dial, Guest};

/// How often to ask.
pub(crate) const EVERY: Duration = Duration::from_secs(5);
/// How long one answer may take. A guest that is busy or out of memory may miss some.
const ANSWER: Duration = Duration::from_secs(1);

/// Asks until it is dropped.
pub(crate) struct Pulse {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Pulse {
    /// Calls `restarted` if `guest` says one day that it has not booted when it did at `boot`.
    pub fn start(
        guest: Arc<Guest<impl Dial + Send + Sync + 'static>>,
        boot: BootTimes,
        every: Duration,
        restarted: impl FnOnce() + Send + 'static,
    ) -> Self {
        let (stop, stopped) = channel();
        let thread = std::thread::spawn(move || {
            while stopped.recv_timeout(every) == Err(RecvTimeoutError::Timeout) {
                // Only another answer means something. None can have many reasons.
                if guest.wait_ready(ANSWER).is_ok_and(|now| now != boot) {
                    return restarted();
                }
            }
        });
        Self {
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}

impl Drop for Pulse {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use moatvm_proto::{Reply, Request, VERSION, frame};

    use super::*;

    /// A guest that gives these answers one after the other, and then the last one again and again. `None`: it is not
    /// there.
    fn guest(answers: Vec<Option<u64>>) -> (Arc<Guest<impl Dial + Send + Sync>>, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let answers = Mutex::new(answers.into_iter().peekable());
        let dial = move |_: u32| {
            count.fetch_add(1, Ordering::Relaxed);
            let mut answers = answers.lock().expect("lock");
            let answer = answers.next().unwrap_or(Some(1));
            let started_us = answer.ok_or(io::ErrorKind::ConnectionRefused)?;
            let (ours, theirs) = UnixStream::pair()?;
            std::thread::spawn(move || {
                let _: Request = frame::receive(&theirs).expect("a request");
                let reply = Reply::Hello {
                    version: VERSION,
                    started_us,
                    ready_us: 2,
                };
                let _ = frame::send(&theirs, &reply);
            });
            Ok(ours)
        };
        (Arc::new(Guest::new(dial)), asked)
    }

    fn pulse(answers: Vec<Option<u64>>, until: impl Fn(usize, bool) -> bool) -> bool {
        let (guest, asked) = guest(answers);
        let restarted = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&restarted);
        let boot = BootTimes {
            started_us: 1,
            ready_us: 2,
        };
        let pulse = Pulse::start(guest, boot, Duration::from_millis(1), move || {
            seen.fetch_add(1, Ordering::Relaxed);
        });
        let start = Instant::now();
        while !until(asked.load(Ordering::Relaxed), restarted.load(Ordering::Relaxed) > 0) {
            assert!(start.elapsed() < Duration::from_secs(10), "takes too long");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(pulse);
        restarted.load(Ordering::Relaxed) > 0
    }

    #[test]
    fn another_start_is_noticed() {
        assert!(pulse(vec![Some(1), Some(1), Some(7)], |_, restarted| restarted));
        assert!(pulse(vec![Some(1), None, None, Some(7)], |_, restarted| restarted));
    }

    #[test]
    fn silence_and_the_same_answer_mean_nothing() {
        assert!(!pulse(vec![Some(1), None, None, Some(1)], |asked, _| asked > 20));
    }
}
