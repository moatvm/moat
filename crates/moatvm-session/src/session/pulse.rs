//! Notices when the guest has started again, and sets its clock.
//!
//! On macOS a guest that reboots, or whose kernel panics, comes up again: nobody is told, and the connections with it stay
//! open without anybody at their other end. The session would wait for its agent for ever. So this asks `moat-init` from
//! time to time when it has started.
//!
//! That is not a countermeasure. Root in the VM can answer whatever it likes, and gains nothing: it is in the same VM
//! behind the same walls, and can also keep the session waiting by doing nothing.
//!
//! The clock of the guest stands still while the host sleeps, so after every answer the host also says what time it is
//! (`docs/init.md`).

#![cfg_attr(
    not(target_os = "macos"),
    allow(dead_code, reason = "Firecracker ends when the guest reboots")
)]

use std::sync::Arc;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
                match guest.wait_ready(ANSWER) {
                    Ok(now) if now != boot => return restarted(),
                    Ok(_) => {
                        // The next one comes soon, so it does not matter if this one fails.
                        if let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) {
                            let _ = guest.set_clock(now, ANSWER);
                        }
                    }
                    // Only another answer means something. None can have many reasons.
                    Err(_) => {}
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

    /// What the guest was asked: how often when it has started, and the times it was told.
    #[derive(Default)]
    struct Asked {
        count: AtomicUsize,
        clock: Mutex<Vec<u64>>,
    }

    /// A guest that gives these answers one after the other, and then the last one again and again. `None`: it says
    /// nothing.
    fn guest(answers: Vec<Option<u64>>) -> (Arc<Guest<impl Dial + Send + Sync>>, Arc<Asked>) {
        let asked = Arc::<Asked>::default();
        let state = Arc::clone(&asked);
        let answers = Arc::new(Mutex::new(answers.into_iter()));
        let dial = move |_: u32| {
            let (ours, theirs) = UnixStream::pair()?;
            let (asked, answers) = (Arc::clone(&state), Arc::clone(&answers));
            std::thread::spawn(move || {
                let reply = match frame::receive(&theirs).expect("a request") {
                    Request::Hello => {
                        asked.count.fetch_add(1, Ordering::Relaxed);
                        let Some(started_us) = answers.lock().expect("lock").next().unwrap_or(Some(1)) else {
                            return;
                        };
                        Reply::Hello {
                            version: VERSION,
                            started_us,
                            ready_us: 2,
                        }
                    }
                    Request::SetClock { unix_ms } => {
                        asked.clock.lock().expect("lock").push(unix_ms);
                        // It does not matter what comes back.
                        Reply::Error {
                            message: "no".to_owned(),
                        }
                    }
                    other => panic!("{other:?}"),
                };
                let _ = frame::send(&theirs, &reply);
            });
            io::Result::Ok(ours)
        };
        (Arc::new(Guest::new(dial)), asked)
    }

    /// Returns whether another start was noticed, and the times the guest was told.
    fn pulse(answers: Vec<Option<u64>>, until: impl Fn(usize, bool) -> bool) -> (bool, Vec<u64>) {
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
        while !until(
            asked.count.load(Ordering::Relaxed),
            restarted.load(Ordering::Relaxed) > 0,
        ) {
            assert!(start.elapsed() < Duration::from_secs(10), "takes too long");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(pulse);
        let told = asked.clock.lock().expect("lock").clone();
        (restarted.load(Ordering::Relaxed) > 0, told)
    }

    #[test]
    fn another_start_is_noticed() {
        assert!(pulse(vec![Some(1), Some(1), Some(7)], |_, restarted| restarted).0);
        assert!(pulse(vec![Some(1), None, None, Some(7)], |_, restarted| restarted).0);
    }

    #[test]
    fn silence_and_the_same_answer_mean_nothing() {
        assert!(!pulse(vec![Some(1), None, None, Some(1)], |asked, _| asked > 20).0);
    }

    #[test]
    fn the_guest_is_told_the_time_again_and_again() {
        let now = || SystemTime::now().duration_since(UNIX_EPOCH).expect("time").as_millis();
        let before = now();
        let (_, told) = pulse(vec![Some(1)], |asked, _| asked > 5);
        assert!(told.len() >= 5, "{told:?}");
        let range = before..=now();
        assert!(told.iter().all(|&ms| range.contains(&ms.into())), "{told:?} {range:?}");
    }
}
