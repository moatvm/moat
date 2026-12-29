//! Frames that wait to be sent.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use moatvm_proto::frame::{self, Kind, MAX_DATA};

/// How much may be in a queue before [`Outbox::wait_for_space`] waits.
const MAX_QUEUED: usize = 256 << 10;

/// What is on its way to one connection. A thread of its own writes it, so that nobody else has to wait for the other
/// side.
pub(crate) struct Outbox {
    stream: UnixStream,
    queue: Mutex<Queue>,
    changed: Condvar,
}

#[derive(Default)]
struct Queue {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    /// Nothing comes after what is in the queue.
    closed: bool,
    /// Nothing is sent any more.
    done: bool,
}

impl Outbox {
    /// If the other side takes nothing for as long as `patience`, the connection is closed.
    pub fn start(stream: UnixStream, patience: Option<Duration>) -> io::Result<Arc<Self>> {
        stream.set_write_timeout(patience)?;
        let outbox = Arc::new(Self {
            stream,
            queue: Mutex::default(),
            changed: Condvar::new(),
        });
        let sender = Arc::clone(&outbox);
        thread::spawn(move || sender.send());
        Ok(outbox)
    }

    /// Only for reading: what is written has to go through the queue.
    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }

    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, queue: MutexGuard<'a, Queue>, busy: impl Fn(&Queue) -> bool) -> MutexGuard<'a, Queue> {
        self.changed
            .wait_while(queue, |queue| busy(queue))
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn push(&self, frame: Vec<u8>) {
        let mut queue = self.lock();
        if !queue.closed && !queue.done {
            queue.bytes += frame.len();
            queue.frames.push_back(frame);
            self.changed.notify_all();
        }
    }

    pub fn push_data(&self, bytes: &[u8]) {
        for part in bytes.chunks(MAX_DATA) {
            let mut out = Vec::new();
            if frame::write(&mut out, Kind::Data, part).is_ok() {
                self.push(out);
            }
        }
    }

    pub fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }

    /// Ends the connection, for example because the other side has gone. What is still in the queue is dropped.
    pub fn give_up(&self) {
        let mut queue = self.lock();
        queue.done = true;
        queue.frames.clear();
        self.changed.notify_all();
        drop(queue);
        // The other side can still read what is on its way, and whoever reads from the connection here notices.
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    /// Whether [`Outbox::wait_for_space`] would not wait.
    pub fn has_space(&self) -> bool {
        self.lock().bytes <= MAX_QUEUED
    }

    pub fn wait_for_space(&self) {
        drop(self.wait(self.lock(), |queue| !queue.done && queue.bytes > MAX_QUEUED));
    }

    pub fn wait_until_sent(&self) {
        drop(self.wait(self.lock(), |queue| !queue.done));
    }

    /// The thread.
    fn send(&self) {
        loop {
            let mut queue = self.wait(self.lock(), |queue| {
                !queue.done && !queue.closed && queue.frames.is_empty()
            });
            // If the other side has gone, the queue is empty as well.
            let Some(frame) = queue.frames.pop_front() else { break };
            drop(queue);
            // It fails after a while in which nothing was taken.
            if (&self.stream).write_all(&frame).is_err() {
                break;
            }
            let mut queue = self.lock();
            queue.bytes = queue.bytes.saturating_sub(frame.len());
            drop(queue);
            self.changed.notify_all();
        }
        self.give_up();
    }
}
