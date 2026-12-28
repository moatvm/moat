//! The session log: every connection, DNS lookup and denial, one JSON object per line.
//!
//! The log fails closed. Whoever lets something through records it first, and if [`Log::record`] returns an error, it
//! refuses instead. So an agent that fills the disk or the log cannot act unseen. The events are in `docs/log.md`.
//! [`Reader`] reads them again.

mod read;

use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;

pub use read::{Content, Entry, Line, MAX_LINE, Reader, Time};

/// UTC with milliseconds, RFC 3339.
const TIME: &[BorrowedFormatItem<'_>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");

/// Something that happened in a session.
///
/// Names, paths and the like come from the guest. Bound their size before they get here; everything but printable ASCII
/// in them is escaped. Never put a credential, a header or a query string into an event.
#[derive(Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event<'a> {
    /// The session starts. Always the first event.
    Session {
        /// Its name, which is also in the name of the branch.
        name: &'a str,
        /// What the user calls it, which is in the name of the branch, too.
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<&'a str>,
        /// The digest of the image.
        image: &'a str,
        /// The commit the agent starts from.
        base: &'a str,
        /// What applies to requests no rule and no preset is about: `deny`, `ask` or `allow`.
        mode: &'a str,
        presets: &'a [&'a str],
        /// How many rules of the user there are.
        rules: usize,
        /// What runs in the VM, such as `claude`.
        agent: &'a str,
        /// The directory of the user's repository.
        repository: &'a str,
    },
    /// A step of the setup has ended. What comes after the last one is the agent's.
    Setup {
        /// What it was, such as `npm install -g @openai/codex@latest`.
        step: &'a str,
        /// Its exit code, as the guest says. `None` if nobody knows it.
        exit: Option<u8>,
    },
    /// Files that came back besides the commits, or did not.
    Output {
        /// The paths that were asked for and have arrived.
        paths: &'a [&'a str],
        /// Those of which nothing has.
        missing: &'a [&'a str],
        /// Where they are. `None` if there is nothing.
        directory: Option<&'a str>,
        files: u64,
        bytes: u64,
        /// How many entries were left out, such as links.
        left_out: u64,
        /// It could not be fetched or unpacked, or not all of it.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        failed: bool,
    },
    /// The session has ended.
    End {
        /// The exit code of the agent, as the guest says. `None` if it did not get that far.
        exit: Option<u8>,
        /// The branch with the result. `None` if there is nothing new.
        branch: Option<&'a str>,
        /// The commit the branch points to.
        commit: Option<&'a str>,
        /// There may be something new, but it could not be fetched or taken over.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        failed: bool,
    },
    /// The resolver answered a query.
    Dns {
        name: &'a str,
        /// The record type, such as `A`, or `TYPE12345` for one without a name here.
        #[serde(rename = "type")]
        kind: &'a str,
        answer: DnsAnswer,
    },
    /// The resolver got something that is not a query it can read.
    DnsInvalid { reason: &'a str },
    /// The resolver dropped queries because the guest asked too fast.
    DnsDropped { queries: u64 },
    /// The proxy closed a connection before there was a request on it.
    ConnectionDenied {
        /// The name the guest wanted, if it said one.
        host: Option<&'a str>,
        reason: &'a str,
    },
    /// The proxy decided about a request. Written before anything is sent.
    Request {
        /// Counts the requests of a session. The [`Event::Response`] has the same.
        id: u64,
        method: &'a str,
        /// `https` or `http`.
        scheme: &'a str,
        host: Option<&'a str>,
        /// Decoded and without the query, which can hold signatures and tokens.
        path: Option<&'a str>,
        decision: Decision,
        /// What decided: a rule, a preset, the mode or a check of the proxy.
        reason: &'a str,
    },
    /// An allowed request ended.
    Response {
        id: u64,
        /// `None` if there was no response.
        status: Option<u16>,
        /// Bytes of the request body that left, and of the response body that came back.
        sent: u64,
        received: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<&'a str>,
        /// The proxy has stopped it after all: the host leads to a private address, or the body is longer than the
        /// upload limit, which shows only when it is sent. The error says why.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        denied: bool,
    },
    /// The proxy asks the user about something the policy does not decide.
    Question {
        /// Counts the questions of a session. The [`Event::Answer`] has the same.
        id: u64,
        asks: Asked,
        /// `None` if it is about an upload limit, which can hold for several.
        host: Option<&'a str>,
    },
    /// The user has answered.
    Answer { id: u64, answer: Answer },
    /// The firewall stopped a packet of the guest. Only some of many are recorded, see [`Event::Firewall`].
    Packet {
        reason: PacketReason,
        /// The IP protocol number: 1 is ICMP, 6 TCP, 17 UDP.
        protocol: u8,
        destination: Ipv4Addr,
        /// The destination port, for TCP and UDP.
        #[serde(skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
    },
    /// How many packets the firewall stopped in the whole session.
    Firewall { denied: u64, spoofed: u64 },
}

/// What the proxy did with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
}

/// What the agent wants to do when the user is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Asked {
    /// Read from a host.
    Read,
    /// Send something to a host.
    Send,
    /// Send more than the limit.
    Upload,
}

/// What the user says to a question.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// Yes, for one request.
    Once,
    /// Yes, for the session.
    Session,
    /// Yes, and the policy gets a rule.
    Policy,
    /// No, for the session.
    Deny,
    /// No, and no more questions.
    Never,
}

/// Why the firewall stopped a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketReason {
    /// The guest may not go there, or has too many connections.
    Denied,
    /// The source address is not the guest's.
    Spoofed,
}

/// What the resolver answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
struct Timed<'a> {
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
        let mut line = to_ascii(&serde_json::to_string(&Timed { time, event })?);
        line.push('\n');

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.failed {
            return Err(io::Error::other("the session log failed before"));
        }
        let result = match state.left.checked_sub(line.len() as u64) {
            None => Err(io::Error::new(io::ErrorKind::StorageFull, "the session log is full")),
            Some(left) => {
                state.left = left;
                state.out.write_all(line.as_bytes()).and_then(|()| state.out.flush())
            }
        };
        state.failed = result.is_err();
        result
    }
}

/// Escapes what JSON leaves as it is although it can change what a terminal shows: DEL, the control characters U+0080
/// to U+009F, and everything beyond, such as marks that turn the direction of the text. In valid JSON these can only be
/// inside strings, where an escape means the same.
fn to_ascii(json: &str) -> String {
    let mut ascii = String::with_capacity(json.len() + 1);
    for c in json.chars() {
        if matches!(c, ' '..='~') {
            ascii.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                ascii.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    ascii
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
    fn stopped_packets() {
        let ping = Event::Packet {
            reason: PacketReason::Denied,
            protocol: 1,
            destination: Ipv4Addr::new(192, 168, 1, 1),
            port: None,
        };
        let forged = Event::Packet {
            reason: PacketReason::Spoofed,
            protocol: 6,
            destination: Ipv4Addr::new(198, 18, 0, 1),
            port: Some(443),
        };
        let total = Event::Firewall { denied: 3, spoofed: 1 };
        for (event, want) in [
            (
                ping,
                r#"{"event":"packet","reason":"denied","protocol":1,"destination":"192.168.1.1"}"#,
            ),
            (
                forged,
                r#"{"event":"packet","reason":"spoofed","protocol":6,"destination":"198.18.0.1","port":443}"#,
            ),
            (total, r#"{"event":"firewall","denied":3,"spoofed":1}"#),
        ] {
            assert_eq!(serde_json::to_string(&event).expect("JSON"), want);
        }
    }

    #[test]
    fn only_printable_ascii() {
        let name = "\u{0}\u{1b}\u{7f}\u{80}\u{9b}2J\u{9f}\u{202e}\u{e9}\u{1f980}\"\\";
        let out = Shared::default();
        Log::new(out.clone(), 10_000)
            .record(&Event::Dns {
                name,
                kind: "A",
                answer: DnsAnswer::Denied,
            })
            .expect("record");
        let text = out.text();
        let line = text.strip_suffix('\n').expect("a line");
        assert!(line.bytes().all(|b| matches!(b, b' '..=b'~')), "{line:?}");
        let read: serde_json::Value = serde_json::from_str(line).expect("JSON");
        assert_eq!(read["name"], name, "nothing is lost");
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
