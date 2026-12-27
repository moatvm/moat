//! Who is connected. Everybody on the machine can connect, so those that have not shown a key must not be able to keep out
//! the ones that have.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::sleep;

/// How many connections there can be on which nobody has shown a key. For another one the oldest has to go.
const MAX_STRANGERS: usize = 64;
/// How many with a key. A browser makes about six.
const MAX_KNOWN: usize = 64;

pub struct Connections {
    /// The oldest first.
    strangers: Mutex<VecDeque<Arc<Connection>>>,
    room: Arc<Semaphore>,
}

#[derive(Default)]
pub struct Connection {
    /// The place among those with a key.
    known: Mutex<Option<OwnedSemaphorePermit>>,
    close: Notify,
}

impl Default for Connections {
    fn default() -> Self {
        Self {
            strangers: Mutex::default(),
            room: Arc::new(Semaphore::new(MAX_KNOWN)),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Connections {
    /// Somebody has connected.
    pub fn add(&self) -> Arc<Connection> {
        let connection = Arc::new(Connection::default());
        let mut strangers = lock(&self.strangers);
        strangers.push_back(Arc::clone(&connection));
        if strangers.len() > MAX_STRANGERS
            && let Some(oldest) = strangers.pop_front()
        {
            oldest.close.notify_one();
        }
        connection
    }

    /// A request on it had a key. If there are too many of those it stays as it was.
    pub fn know(&self, connection: &Arc<Connection>) {
        let mut known = lock(&connection.known);
        if known.is_none() {
            *known = Arc::clone(&self.room).try_acquire_owned().ok();
            if known.is_some() {
                self.remove(connection);
            }
        }
    }

    pub fn remove(&self, connection: &Arc<Connection>) {
        lock(&self.strangers).retain(|other| !Arc::ptr_eq(other, connection));
    }

    /// Waits until the connection has to be closed: after `patience` without a key, whatever it does, or earlier if
    /// others need the place.
    pub async fn until_closed(&self, connection: &Connection, patience: Duration) {
        tokio::select! {
            () = connection.close.notified() => {}
            () = sleep(patience) => {}
        }
        if lock(&connection.known).is_some() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::timeout;

    use super::*;

    const SHORT: Duration = Duration::from_millis(50);

    #[tokio::test]
    async fn strangers_have_to_go_and_others_stay() {
        let connections = Connections::default();
        let known = connections.add();
        connections.know(&known);
        let oldest = connections.add();
        let next = connections.add();
        let is_closed = async |connection: &Connection, patience| {
            let closed = connections.until_closed(connection, patience);
            timeout(SHORT * 4, closed).await.is_ok()
        };
        for _ in 0..MAX_STRANGERS - 1 {
            connections.add();
        }
        let long = Duration::from_secs(60);
        assert!(is_closed(&oldest, long).await);
        assert!(!is_closed(&next, long).await);
        assert!(is_closed(&next, SHORT).await);
        assert!(!is_closed(&known, SHORT).await);
    }

    #[tokio::test]
    async fn a_place_is_free_again_after_the_end() {
        let connections = Connections::default();
        let mut all: Vec<_> = (0..=MAX_KNOWN).map(|_| connections.add()).collect();
        for connection in &all {
            connections.know(connection);
        }
        let last = all.pop().expect("a connection");
        assert!(lock(&last.known).is_none());
        assert_eq!(lock(&connections.strangers).len(), 1);
        drop(all);
        connections.know(&last);
        assert!(lock(&last.known).is_some());
        assert!(lock(&connections.strangers).is_empty());
    }
}
