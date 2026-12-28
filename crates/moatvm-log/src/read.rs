//! Reading a log, also one that a session still writes.

use std::io::{self, BufRead, BufReader, Read};
use std::net::Ipv4Addr;

use serde::Deserialize;

use crate::{Answer, Asked, Decision, DnsAnswer, PacketReason};

/// More than any line can have. The largest part of one is the path or the method of a request, which the proxy limits.
pub const MAX_LINE: usize = 256 * 1024;

/// What an [`Event`](crate::Event) says, read from a log. It has the same names, and what an older version did not write
/// is `None`.
///
/// The values are as the guest has sent them, no longer escaped.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Entry {
    Session {
        name: String,
        #[cfg_attr(test, serde(skip_serializing_if = "Option::is_none"))]
        label: Option<String>,
        image: String,
        base: String,
        mode: String,
        presets: Vec<String>,
        rules: u64,
        agent: Option<String>,
        repository: Option<String>,
    },
    Setup {
        step: String,
        exit: Option<u8>,
    },
    Output {
        paths: Vec<String>,
        missing: Vec<String>,
        directory: Option<String>,
        files: u64,
        bytes: u64,
        left_out: u64,
        #[serde(default)]
        #[cfg_attr(test, serde(skip_serializing_if = "std::ops::Not::not"))]
        failed: bool,
    },
    End {
        exit: Option<u8>,
        branch: Option<String>,
        commit: Option<String>,
        #[serde(default)]
        #[cfg_attr(test, serde(skip_serializing_if = "std::ops::Not::not"))]
        failed: bool,
    },
    Dns {
        name: String,
        #[serde(rename = "type")]
        kind: String,
        answer: DnsAnswer,
    },
    DnsInvalid {
        reason: String,
    },
    DnsDropped {
        queries: u64,
    },
    ConnectionDenied {
        host: Option<String>,
        reason: String,
    },
    Request {
        id: u64,
        method: String,
        scheme: String,
        host: Option<String>,
        path: Option<String>,
        decision: Decision,
        reason: String,
    },
    Response {
        id: u64,
        status: Option<u16>,
        sent: u64,
        received: u64,
        error: Option<String>,
        #[serde(default)]
        #[cfg_attr(test, serde(skip_serializing_if = "std::ops::Not::not"))]
        denied: bool,
    },
    Question {
        id: u64,
        asks: Asked,
        host: Option<String>,
    },
    Answer {
        id: u64,
        answer: Answer,
    },
    Packet {
        reason: PacketReason,
        protocol: u8,
        destination: Ipv4Addr,
        port: Option<u16>,
    },
    Firewall {
        denied: u64,
        spoofed: u64,
    },
}

impl Entry {
    /// Whether it is about something that was stopped.
    pub fn is_denial(&self) -> bool {
        match self {
            Self::DnsInvalid { .. }
            | Self::DnsDropped { .. }
            | Self::ConnectionDenied { .. }
            | Self::Packet { .. }
            | Self::Firewall { .. } => true,
            Self::Dns { answer, .. } => matches!(answer, DnsAnswer::Denied | DnsAnswer::Refused),
            Self::Request { decision, .. } => *decision == Decision::Deny,
            Self::Response { denied, .. } => *denied,
            Self::Session { .. }
            | Self::Setup { .. }
            | Self::Output { .. }
            | Self::End { .. }
            | Self::Question { .. }
            | Self::Answer { .. } => false,
        }
    }
}

/// When something happened, in UTC: `2026-12-26T20:14:09.123Z`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Time(String);

impl TryFrom<String> for Time {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let like = b"0000-00-00T00:00:00.000Z";
        let same = |(byte, like): (u8, &u8)| {
            if *like == b'0' {
                byte.is_ascii_digit()
            } else {
                byte == *like
            }
        };
        if text.len() == like.len() && text.bytes().zip(like).all(same) {
            Ok(Self(text))
        } else {
            Err("not a time as a log has it")
        }
    }
}

impl Time {
    /// Such as `2026-12-26`.
    pub fn date(&self) -> &str {
        self.0.get(..10).unwrap_or_default()
    }

    /// Such as `20:14:09`.
    pub fn clock(&self) -> &str {
        self.0.get(11..19).unwrap_or_default()
    }
}

/// A line of a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// The line as it is in the file, without its end. It is printable ASCII, or empty if the line is [broken](Content).
    pub text: String,
    pub content: Content,
}

/// What a line says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    Event(Time, Entry),
    /// An event, but none that this version knows.
    Unknown(Time),
    /// No event, and why.
    Broken(&'static str),
}

#[derive(Deserialize)]
struct Known {
    time: Time,
    #[serde(flatten)]
    entry: Entry,
}

#[derive(Deserialize)]
struct Any {
    time: Time,
    #[serde(rename = "event")]
    _event: String,
}

impl Line {
    fn broken(why: &'static str) -> Self {
        Self {
            text: String::new(),
            content: Content::Broken(why),
        }
    }

    fn parse(line: &[u8]) -> Self {
        let text = match std::str::from_utf8(line) {
            Ok(text) if text.bytes().all(|b| matches!(b, b' '..=b'~')) => text,
            _ => return Self::broken("it has characters that Moat never writes"),
        };
        let content = if let Ok(Known { time, entry }) = serde_json::from_str(text) {
            Content::Event(time, entry)
        } else if let Ok(Any { time, .. }) = serde_json::from_str(text) {
            Content::Unknown(time)
        } else {
            return Self::broken("it is not an event");
        };
        Self {
            text: text.to_owned(),
            content,
        }
    }
}

/// Reads a log line by line. It never has more than one line in memory, and of that at most [`MAX_LINE`].
pub struct Reader<R> {
    input: BufReader<R>,
    /// The beginning of the line that comes next.
    line: Vec<u8>,
    /// The line is too long, and what is left of it does not matter.
    too_long: bool,
}

impl<R: Read> Reader<R> {
    pub fn new(input: R) -> Self {
        Self {
            input: BufReader::new(input),
            line: Vec::new(),
            too_long: false,
        }
    }

    /// The next line. `None` if there is no complete one, but there can be later, when the session has written more.
    pub fn next_line(&mut self) -> io::Result<Option<Line>> {
        loop {
            let input = match self.input.fill_buf() {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            if input.is_empty() {
                return Ok(None);
            }
            let end = input.iter().position(|&byte| byte == b'\n');
            let part = &input[..end.unwrap_or(input.len())];
            if self.line.len() + part.len() > MAX_LINE {
                self.too_long = true;
                self.line.clear();
            }
            if !self.too_long {
                self.line.extend_from_slice(part);
            }
            let used = part.len() + usize::from(end.is_some());
            self.input.consume(used);
            if end.is_some() {
                let line = if std::mem::take(&mut self.too_long) {
                    Line::broken("it is longer than any event")
                } else {
                    Line::parse(&self.line)
                };
                self.line.clear();
                return Ok(Some(line));
            }
        }
    }

    /// Whether the log ends in the middle of a line, as far as it was read.
    pub fn is_in_a_line(&self) -> bool {
        self.too_long || !self.line.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::{Event, Log};

    /// One of each kind. A new kind has to be here, in [`Entry`], and wherever entries are shown.
    fn events() -> Vec<Event<'static>> {
        let events = vec![
            Event::Session {
                name: "4be1c0",
                label: Some("fix-login"),
                image: "sha256:00",
                base: "0e5cbc8",
                mode: "deny",
                presets: &["anthropic", "npm"],
                rules: 2,
                agent: "claude",
                repository: "/home/jane/\u{e4}\u{202e}",
            },
            Event::Dns {
                name: "a.example",
                kind: "A",
                answer: DnsAnswer::Denied,
            },
            Event::DnsInvalid { reason: "too long" },
            Event::DnsDropped { queries: 7 },
            Event::ConnectionDenied {
                host: None,
                reason: "not a TLS handshake",
            },
            Event::Request {
                id: 1,
                method: "GET",
                scheme: "https",
                host: Some("a.example"),
                path: Some("/\u{1b}[2J\n\u{9b}\"\\\u{1f980}"),
                decision: Decision::Allow,
                reason: "npm",
            },
            Event::Response {
                id: 1,
                status: None,
                sent: 0,
                received: u64::MAX,
                error: Some("broke off"),
                denied: true,
            },
            Event::Question {
                id: 1,
                asks: Asked::Upload,
                host: None,
            },
            Event::Answer {
                id: 1,
                answer: Answer::Never,
            },
            Event::Packet {
                reason: PacketReason::Spoofed,
                protocol: 6,
                destination: Ipv4Addr::new(192, 168, 1, 1),
                port: Some(22),
            },
            Event::Firewall { denied: 3, spoofed: 1 },
            Event::Setup {
                step: "scripts/\u{e4}.sh",
                exit: Some(3),
            },
            Event::Output {
                paths: &["dist"],
                missing: &["a b"],
                directory: Some("/state/outputs/4be1c0"),
                files: 3,
                bytes: 2150,
                left_out: 1,
                failed: true,
            },
            Event::End {
                exit: Some(0),
                branch: Some("moat/4be1c0"),
                commit: None,
                failed: true,
            },
        ];
        let kind = |event: &Event<'_>| match event {
            Event::Session { .. } => 0,
            Event::Dns { .. } => 1,
            Event::DnsInvalid { .. } => 2,
            Event::DnsDropped { .. } => 3,
            Event::ConnectionDenied { .. } => 4,
            Event::Request { .. } => 5,
            Event::Response { .. } => 6,
            Event::Question { .. } => 7,
            Event::Answer { .. } => 8,
            Event::Packet { .. } => 9,
            Event::Firewall { .. } => 10,
            Event::Setup { .. } => 11,
            Event::Output { .. } => 12,
            Event::End { .. } => 13,
        };
        assert!(events.iter().map(kind).eq(0..14), "one of each kind");
        events
    }

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lock").write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn read(log: &[u8]) -> Vec<Line> {
        let mut reader = Reader::new(log);
        std::iter::from_fn(|| reader.next_line().expect("read")).collect()
    }

    #[test]
    fn whatever_is_written_can_be_read() {
        let out = Shared::default();
        let log = Log::new(out.clone(), 100_000);
        let events = events();
        for event in &events {
            log.record(event).expect("record");
        }
        let text = out.0.lock().expect("lock").clone();
        let lines = read(&text);
        assert_eq!(lines.len(), events.len());
        for ((event, line), text) in events.iter().zip(&lines).zip(text.split(|&b| b == b'\n')) {
            assert_eq!(line.text.as_bytes(), text, "as it is in the file");
            let Content::Event(_, entry) = &line.content else {
                panic!("{line:?}");
            };
            // Nothing is lost. What is not there is written as null in one of them.
            let value = |value: serde_json::Result<serde_json::Value>| {
                let mut value = value.expect("JSON");
                value
                    .as_object_mut()
                    .expect("object")
                    .retain(|_, value| !value.is_null());
                value
            };
            assert_eq!(value(serde_json::to_value(entry)), value(serde_json::to_value(event)));
        }
    }

    #[test]
    fn what_was_stopped() {
        let dns = |answer| Entry::Dns {
            name: String::new(),
            kind: String::new(),
            answer,
        };
        for (answer, want) in [
            (DnsAnswer::Proxy, false),
            (DnsAnswer::Empty, false),
            (DnsAnswer::Denied, true),
            (DnsAnswer::Refused, true),
        ] {
            assert_eq!(dns(answer).is_denial(), want, "{answer:?}");
        }
    }

    #[test]
    fn lines_that_are_no_events() {
        let time = r#""time":"2026-12-26T20:14:09.123Z""#;
        type Is = fn(&Content) -> bool;
        let is_broken: Is = |content: &Content| matches!(content, Content::Broken(_));
        let is_unknown: Is = |content: &Content| matches!(content, Content::Unknown(_));
        let is_known: Is = |content: &Content| matches!(content, Content::Event(..));
        let cases: [(String, Is); 12] = [
            // From a newer version, and from an older one.
            (format!(r#"{{{time},"event":"teleport","to":"moon"}}"#), is_unknown),
            (
                format!(r#"{{{time},"event":"dns","name":"a","type":"A","answer":"maybe"}}"#),
                is_unknown,
            ),
            (
                format!(r#"{{{time},"event":"dns_dropped","queries":1,"new":[1]}}"#),
                is_known,
            ),
            (
                format!(
                    r#"{{{time},"event":"session","name":"a","image":"b","base":"c","mode":"deny","presets":[],"rules":0}}"#
                ),
                is_known,
            ),
            (
                r#"{"time":"soon","event":"dns_dropped","queries":1}"#.to_owned(),
                is_broken,
            ),
            (
                r#"{"time":"2026-12-26T20:14:09.\u001b[Z","event":"x"}"#.to_owned(),
                is_broken,
            ),
            (format!("{{{time}}}"), is_broken),
            (format!(r#"{{{time},"event":"dns_dr"#), is_broken),
            (String::new(), is_broken),
            ("[]".to_owned(), is_broken),
            (format!("{{{time},\"event\":\"\u{1b}[2J\"}}"), is_broken),
            (format!("{{{time},\"event\":\"\u{e4}\"}}"), is_broken),
        ];
        for (text, want) in cases {
            let after = r#"{"time":"2026-12-26T20:14:09.123Z","event":"dns_dropped","queries":1}"#;
            let lines = read(format!("{text}\n{after}\n").as_bytes());
            assert!(want(&lines[0].content), "{text}: {:?}", lines[0].content);
            assert_eq!(is_broken(&lines[0].content), lines[0].text.is_empty(), "{text}");
            assert!(lines.len() == 2 && is_known(&lines[1].content), "{text}: it goes on");
        }
    }

    #[test]
    fn a_line_that_is_too_long_takes_no_memory() {
        let good = r#"{"time":"2026-12-26T20:14:09.123Z","event":"dns_dropped","queries":1}"#;
        let start = format!("{good}\n");
        let end = format!("\n{good}\n");
        let endless = io::repeat(b'x').take(10 * MAX_LINE as u64);
        let mut reader = Reader::new(start.as_bytes().chain(endless).chain(end.as_bytes()));
        let mut lines = Vec::new();
        while let Some(line) = reader.next_line().expect("read") {
            lines.push(line);
            assert!(reader.line.capacity() <= 2 * MAX_LINE);
        }
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1], Line::broken("it is longer than any event"));
        assert_eq!(lines[0], lines[2]);
    }

    /// As when a session writes while somebody reads.
    #[test]
    fn a_line_can_come_in_parts() {
        struct Parts(Vec<&'static [u8]>);
        impl Read for Parts {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let part = if self.0.is_empty() { &[] } else { self.0.remove(0) };
                buf[..part.len()].copy_from_slice(part);
                Ok(part.len())
            }
        }
        let mut reader = Reader::new(Parts(vec![
            br#"{"time":"2026-12-26T20:14:09.123Z","#,
            b"",
            br#""event":"dns_dropped","queries":1}"#,
            b"",
            b"\n",
        ]));
        assert!(!reader.is_in_a_line());
        for _ in 0..2 {
            assert_eq!(reader.next_line().expect("read"), None);
            assert!(reader.is_in_a_line());
        }
        let line = reader.next_line().expect("read").expect("a line");
        assert!(matches!(
            line.content,
            Content::Event(_, Entry::DnsDropped { queries: 1 })
        ));
        assert!(!reader.is_in_a_line());
        assert_eq!(reader.next_line().expect("read"), None);
    }
}
