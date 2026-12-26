//! The session log: every connection, DNS lookup and denial, one JSON object per line.
//!
//! The log fails closed. Whoever lets something through records it first, and if [`Log::record`] returns an error, it
//! refuses instead. So an agent that fills the disk or the log cannot act unseen. The events are in `docs/log.md`.

use std::io::{self, Write};
use std::sync::{Mutex, PoisonError};

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;

/// UTC with milliseconds, RFC 3339.
const TIME: &[BorrowedFormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");

/// Something that happened in a session.
///
/// Names, paths and the like come from the guest. Bound their size before they get here; JSON escapes control
/// characters in them. Never put a credential, a header or a query string into an event.
#[derive(Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event<'a> {
    /// The resolver answered a query.
    Dns {
        name: &'a str,
        /// The record type, such as `A`, or `TYPE12345` for one without a name here.
        #[serde(rename = "type")]
        kind: &'a str,
        answer: DnsAnswer,
    },
    /// The resolver dropped queries because the guest asked too fast.
    DnsDropped { queries: u64 },
}

/// What the resolver answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsAnswer {
    /// The proxy's address.
    Proxy,
    /// The policy knows the name, but there is no record of this type.
    Empty,
    /// NXDOMAIN: the policy does not allow the name.
    Denied,
    /// REFUSED: not a query for the internet class.
    Refused,
}

#[derive(Serialize)]
struct Line<'a> {
    time: String,
    #[serde(flatten)]
    event: &'a Event<'a>,
}

/// Writes events to a file or another writer. Shared by all parts of a session.
pub struct Log {
    state: Mutex<State>,
}

struct State {
    out: Box<dyn Write + Send>,
    /// Bytes left before the log is full.
    left: u64,
    failed: bool,
}

impl Log {
    /// A log that takes at most `max_bytes`; after that [`Log::record`] fails.
    pub fn new(out: impl Write + Send + 'static, max_bytes: u64) -> Self {
        Self {
            state: Mutex::new(State {
                out: Box::new(out),
                left: max_bytes,
                failed: false,
            }),
        }
    }

    /// Writes one event. After the first error every call fails, so that no line follows a broken one.
    pub fn record(&self, event: &Event<'_>) -> io::Result<()> {
        let time = OffsetDateTime::now_utc().format(TIME).map_err(io::Error::other)?;
        let mut line = serde_json::to_vec(&Line { time, event })?;
        line.push(b'\n');

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.failed {
            return Err(io::Error::other("the session log failed before"));
        }
        let result = match state.left.checked_sub(line.len() as u64) {
            None => Err(io::Error::new(io::ErrorKind::StorageFull, "the session log is full")),
            Some(left) => {
                state.left = left;
                state.out.write_all(&line).and_then(|()| state.out.flush())
            }
        };
        state.failed = result.is_err();
        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Shared {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("lock").clone()).expect("UTF-8")
        }
    }

    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lock").write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    const LOOKUP: Event<'_> = Event::Dns {
        name: "evil.example",
        kind: "A",
        answer: DnsAnswer::Denied,
    };

    #[test]
    fn one_json_object_per_line() {
        let out = Shared::default();
        let log = Log::new(out.clone(), 10_000);
        log.record(&LOOKUP).expect("record");
        log.record(&Event::DnsDropped { queries: 7 }).expect("record");
        log.record(&Event::Dns {
            name: "a\n{\"event\":\"x\"}\u{1b}[2J",
            kind: "A",
            answer: DnsAnswer::Denied,
        })
        .expect("record");
        let text = out.text();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 3, "a name cannot start a line of its own: {text}");
        let (time, rest) = lines[0].split_at(r#"{"time":"2026-12-26T10:00:00.000Z","#.len());
        assert!(time.starts_with(r#"{"time":"2"#) && time.ends_with(r#"Z","#), "{time}");
        assert_eq!(
            rest,
            r#""event":"dns","name":"evil.example","type":"A","answer":"denied"}"#
        );
        assert!(
            lines[1].ends_with(r#""event":"dns_dropped","queries":7}"#),
            "{}",
            lines[1]
        );
        assert!(!text.contains('\u{1b}'), "no terminal escapes in the log");
    }

    #[test]
    fn full_log_stays_failed() {
        let out = Shared::default();
        let log = Log::new(out.clone(), 150);
        log.record(&LOOKUP).expect("the first line fits");
        let before = out.text();
        assert_eq!(
            log.record(&LOOKUP).expect_err("full").kind(),
            io::ErrorKind::StorageFull
        );
        log.record(&Event::DnsDropped { queries: 1 })
            .expect_err("a shorter line would fit, but comes after a loss");
        assert_eq!(out.text(), before);
    }

    #[test]
    fn write_error_stays_failed() {
        /// Fails once and would work again, like a disk that has room again.
        struct FailsOnce(bool);
        impl Write for FailsOnce {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    Ok(buf.len())
                } else {
                    Err(io::ErrorKind::StorageFull.into())
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let log = Log::new(FailsOnce(false), 10_000);
        log.record(&LOOKUP).expect_err("disk full");
        log.record(&LOOKUP).expect_err("still failed");
    }
}
