//! What the firewall of the VM stops, on its way into the session log.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use moatvm_log::Log;
use moatvm_vm::{Denial, Denials};

/// How often the thread that logs denials looks whether the session has ended.
const DENIALS_PAUSE: Duration = Duration::from_millis(200);

/// Writes what the firewall stops into the session log.
pub(crate) struct DenialLog {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DenialLog {
    pub fn start(mut denials: Denials, log: Arc<Log>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            follow_denials(
                || denials.next(DENIALS_PAUSE),
                || stopped.load(Ordering::Relaxed),
                |denial| {
                    let _ = log.record(&denial.event());
                },
            );
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    pub fn stop(mut self) {
        self.end();
    }

    fn end(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for DenialLog {
    fn drop(&mut self) {
        self.end();
    }
}

/// Passes on what the firewall stops, until nothing has come for a whole wait after the end. The kernel holds packets back
/// for up to 0.1 seconds, so a wait that began before the end can be over before the last ones are there.
fn follow_denials(
    mut next: impl FnMut() -> io::Result<Vec<Denial>>,
    has_ended: impl Fn() -> bool,
    mut record: impl FnMut(&Denial),
) {
    loop {
        let is_last = has_ended();
        // After an error the counters still have everything. The packets are stopped in any case.
        let Ok(denials) = next() else { return };
        denials.iter().for_each(&mut record);
        if denials.is_empty() && is_last {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use moatvm_vm::HOST_ADDRESS;

    use super::*;

    /// An agent could otherwise try something right before its end, and only the number of packets would say so.
    #[test]
    fn what_is_stopped_right_before_the_end_is_in_the_log() {
        let denial = Denial {
            reason: moatvm_log::PacketReason::Denied,
            protocol: 6,
            source: HOST_ADDRESS,
            destination: HOST_ADDRESS,
            port: Some(22),
        };
        let ended = std::cell::Cell::new(false);
        // The session ends during the first wait, and the kernel brings the packet only after it.
        let mut waits = [vec![], vec![denial], vec![]].into_iter();
        let next = || {
            ended.set(true);
            Ok(waits.next().expect("it goes on after the end"))
        };
        let mut recorded = Vec::new();
        follow_denials(next, || ended.get(), |denial| recorded.push(*denial));
        assert_eq!(recorded, [denial]);
    }
}
