//! `moat log`: what a session did, for people or as it is in the file. And `moat log prune`.
//!
//! Much of a log comes from the guest. In the file it is escaped, and reading takes that away again, so nothing gets to
//! the terminal here that has not been through [`printable`] or [`url_path`].

use std::fmt::Write as _;
use std::io::{self, BufWriter, Write};
use std::time::Duration;

use moatvm_log::{Answer, Asked, Content, Decision, DnsAnswer, Entry, Line, PacketReason, Time};
use moatvm_session::logs::{self, Next};
use moatvm_session::{Error, User, printable};

use crate::cli::EXIT_OK;
use crate::run::state;
use crate::sessions::say;
use crate::table::size;

/// The arguments of `moat log`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogArgs {
    pub session: Option<String>,
    /// Only what was stopped.
    pub denied: bool,
    /// Goes on as long as the session runs.
    pub follow: bool,
    /// The lines as they are in the file.
    pub json: bool,
}

/// How many characters of a path are shown.
const MAX_PATH: usize = 1024;
/// Where the reason starts, if what comes before it is not longer.
const REASON: usize = 50;

/// `moat log`
pub fn show(args: &LogArgs, out: &mut dyn Write) -> Result<u8, Error> {
    let mut log = logs::open(&state(&User::current()?)?, args.session.as_deref(), args.follow)?;
    let (name, mut out) = (log.name.clone(), BufWriter::new(out));
    let mut view = View::new(args, &name);
    let mut closed = false;
    while !closed {
        let next = log.next_line()?;
        let done = matches!(next, Next::End { .. });
        let written = view.show(&next, &mut out).and_then(|()| match next {
            Next::Line(_) => Ok(()),
            Next::Quiet | Next::End { .. } => out.flush(),
        });
        closed = match written {
            // Such as `moat log | head`: whoever reads has enough.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => true,
            Err(source) => {
                return Err(Error::Io {
                    what: "write the log".to_owned(),
                    source,
                });
            }
            Ok(()) => done,
        };
    }
    Ok(EXIT_OK)
}

/// `moat log prune`
pub fn prune(days: u32) -> Result<u8, Error> {
    let older_than = Duration::from_secs(u64::from(days) * 24 * 60 * 60);
    let pruned = logs::prune(&state(&User::current()?)?, older_than)?;
    let sessions = if pruned.sessions == 1 { "session" } else { "sessions" };
    say(&match (pruned.sessions, days) {
        (0, 0) => "there is no log of a session that has ended".to_owned(),
        (0, 1) => "no log is older than a day".to_owned(),
        (0, _) => format!("no log is older than {days} days"),
        (count, _) => format!(
            "removed the logs of {count} {sessions}: {} are free",
            size(pruned.bytes)
        ),
    });
    Ok(EXIT_OK)
}

/// Turns a log into what is shown of it.
struct View<'a> {
    args: &'a LogArgs,
    name: &'a str,
    /// The day of the last line.
    date: String,
    /// The number of the last line.
    number: u64,
    /// Whether the log says how the session ended.
    ended: bool,
}

impl<'a> View<'a> {
    fn new(args: &'a LogArgs, name: &'a str) -> Self {
        Self {
            args,
            name,
            date: String::new(),
            number: 0,
            ended: false,
        }
    }

    fn show(&mut self, next: &Next, out: &mut dyn Write) -> io::Result<()> {
        match next {
            Next::Line(line) => {
                self.number += 1;
                if self.args.json {
                    self.json(line, out)
                } else {
                    self.text(line, out)
                }
            }
            Next::Quiet => Ok(()),
            Next::End { alive, cut_off } => self.end(*alive, *cut_off, out),
        }
    }

    fn json(&self, line: &Line, out: &mut dyn Write) -> io::Result<()> {
        match &line.content {
            // A program that reads this may give up on it.
            Content::Broken(why) => {
                say(&format!("line {} is left out: {why}", self.number));
                Ok(())
            }
            Content::Event(_, entry) if self.args.denied && !entry.is_denial() => Ok(()),
            // One that is not known could be about something that was stopped.
            Content::Event(..) | Content::Unknown(_) => writeln!(out, "{}", line.text),
        }
    }

    fn text(&mut self, line: &Line, out: &mut dyn Write) -> io::Result<()> {
        let (time, text) = match &line.content {
            Content::Broken(why) => return writeln!(out, "line {} cannot be read: {why}", self.number),
            Content::Unknown(time) => {
                // Spaces are only in its texts, and a path can be one of them: see `url_path`.
                let text = line.text.replace(' ', "\\u0020");
                (time, columns("?", &printable(&text), ""))
            }
            Content::Event(time, entry) => {
                self.ended |= matches!(entry, Entry::End { .. });
                // The first and the last line say what this is, whatever else is shown.
                let frame = matches!(entry, Entry::Session { .. } | Entry::End { .. });
                if self.args.denied && !entry.is_denial() && !frame {
                    return Ok(());
                }
                match entry {
                    Entry::Session { .. } => {
                        time.date().clone_into(&mut self.date);
                        return writeln!(out, "{}", describe(time, entry));
                    }
                    Entry::End { failed, .. } => {
                        self.day(time, out)?;
                        writeln!(out, "{}", describe(time, entry))?;
                        // It also says where the work is, if there is some of it.
                        return if *failed { self.words(out) } else { Ok(()) };
                    }
                    _ => (time, describe(time, entry)),
                }
            }
        };
        self.day(time, out)?;
        writeln!(out, "{}  {text}", time.clock())
    }

    /// Says when a new day begins. The lines have only the time.
    fn day(&mut self, time: &Time, out: &mut dyn Write) -> io::Result<()> {
        if self.date == time.date() {
            return Ok(());
        }
        time.date().clone_into(&mut self.date);
        writeln!(out, "{} UTC", self.date)
    }

    fn end(&self, alive: bool, cut_off: bool, out: &mut dyn Write) -> io::Result<()> {
        // While a session writes, that is nothing special.
        let cut_off = cut_off && !alive;
        if self.args.json {
            if cut_off {
                say("the last line is left out: it is not complete");
            }
            return Ok(());
        }
        if cut_off {
            writeln!(out, "the last line is not complete")?;
        }
        if alive && !self.ended {
            writeln!(out, "session {} is still running", self.name)?;
        } else if !self.ended {
            writeln!(out, "session {} was killed or has failed", self.name)?;
            self.words(out)?;
        }
        Ok(())
    }

    /// Where the user finds out more.
    fn words(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "what Moat said about it: moat attach {}", self.name)
    }
}

/// What happened, to whom or what, and why.
fn columns(what: &str, about: &str, why: &str) -> String {
    let line = format!("{what:<6}  {about:<REASON$}  {why}");
    line.trim_end().to_owned()
}

/// An event in words. All but the first and the last one of a session get the time in front.
fn describe(time: &Time, entry: &Entry) -> String {
    match entry {
        Entry::Session {
            name,
            image,
            base,
            mode,
            presets,
            rules,
            agent,
            repository,
        } => {
            let mut text = format!("session {}, {} {} UTC", printable(name), time.date(), time.clock());
            if let (Some(agent), Some(repository)) = (agent, repository) {
                let _ = write!(text, ", {} in {}", printable(agent), printable(repository));
            }
            let start = |text: &str, length| printable(&text.chars().take(length).collect::<String>());
            let image = image.strip_prefix("sha256:").unwrap_or(image);
            let _ = write!(
                text,
                ", from commit {}, image {}, mode {}",
                start(base, 7),
                start(image, 12),
                printable(mode)
            );
            if !presets.is_empty() {
                let _ = write!(text, ", presets {}", printable(&presets.join(", ")));
            }
            match rules {
                0 => {}
                1 => text.push_str(", 1 rule"),
                more => {
                    let _ = write!(text, ", {more} rules");
                }
            }
            text
        }
        Entry::Setup { step, exit } => {
            let how = match exit {
                Some(0) => "done".to_owned(),
                Some(code) => format!("exit code {code}"),
                None => "broke off".to_owned(),
            };
            columns("setup", &printable(step), &how)
        }
        Entry::End {
            exit, branch, failed, ..
        } => {
            let how = match exit {
                Some(code) => format!("with exit code {code}"),
                None => "without an exit code".to_owned(),
            };
            let result = match branch {
                Some(branch) => format!("branch {}", printable(branch)),
                None if *failed => "but its work could not be taken over".to_owned(),
                None => "nothing new".to_owned(),
            };
            format!("ended {} {how}, {result}", time.clock())
        }
        Entry::Dns { name, kind, answer } => {
            let answer = match answer {
                DnsAnswer::Proxy => "proxy",
                DnsAnswer::Empty => "empty",
                DnsAnswer::Denied => "denied",
                DnsAnswer::Refused => "refused",
            };
            columns("dns", &format!("{} {}", printable(kind), printable(name)), answer)
        }
        Entry::DnsInvalid { reason } => columns("dns", "not a valid query", &printable(reason)),
        Entry::DnsDropped { queries } => columns("dns", &format!("{queries} queries dropped"), "too many at once"),
        Entry::ConnectionDenied { host, reason } => {
            let to = host.as_deref().map_or("an unknown host".to_owned(), printable);
            columns("deny", &format!("connection to {to}"), &printable(reason))
        }
        Entry::Request {
            id,
            method,
            scheme,
            host,
            path,
            decision,
            reason,
        } => {
            let decision = match decision {
                Decision::Allow => "allow",
                Decision::Deny => "deny",
            };
            let host = host.as_deref().map_or("?".to_owned(), printable);
            let path = path.as_deref().map_or_default(url_path);
            let about = format!("#{id} {} {}://{host}{path}", printable(method), printable(scheme));
            columns(decision, &about, &printable(reason))
        }
        Entry::Response {
            id,
            status,
            sent,
            received,
            error,
            denied,
        } => {
            let status = status.map_or("no response".to_owned(), |status| status.to_string());
            let mut about = format!("#{id} {status}, {} sent, {} received", size(*sent), size(*received));
            if let Some(error) = error {
                let _ = write!(about, ", {}", printable(error));
            }
            columns(if *denied { "deny" } else { "" }, &about, "")
        }
        Entry::Question { id, asks, host } => {
            let host = host.as_deref().map(printable);
            let about = match (asks, host) {
                (Asked::Read, Some(host)) => format!("read from {host}"),
                (Asked::Read, None) => "read".to_owned(),
                (Asked::Send, Some(host)) => format!("send to {host}"),
                (Asked::Send, None) => "send".to_owned(),
                (Asked::Upload, Some(host)) => format!("send more than the limit to {host}"),
                (Asked::Upload, None) => "send more than the limit".to_owned(),
            };
            columns("ask", &format!("question {id}: {about}"), "")
        }
        Entry::Answer { id, answer } => {
            let answer = match answer {
                Answer::Once => "yes, for one request",
                Answer::Session => "yes, for the session",
                Answer::Policy => "yes, and the policy has a rule now",
                Answer::Deny => "no, for the session",
                Answer::Never => "no, and no more questions",
            };
            columns("answer", &format!("question {id}: {answer}"), "")
        }
        Entry::Packet {
            reason,
            protocol,
            destination,
            port,
        } => {
            let protocol = match protocol {
                1 => "icmp".to_owned(),
                6 => "tcp".to_owned(),
                17 => "udp".to_owned(),
                other => format!("protocol {other}"),
            };
            let port = port.map_or(String::new(), |port| format!(":{port}"));
            let why = match reason {
                PacketReason::Denied => "denied",
                PacketReason::Spoofed => "forged source address",
            };
            columns("packet", &format!("{protocol} {destination}{port}"), why)
        }
        Entry::Firewall { denied, spoofed } => columns(
            "packet",
            &format!("in the whole session {denied} denied, {spoofed} with a forged source address"),
            "",
        ),
    }
}

/// A path as it is in a URL. Spaces are not left as they are: with enough of them, a path could go on in the next row of
/// the terminal and look like a line of its own.
fn url_path(path: &str) -> String {
    let mut url = String::new();
    for byte in path.bytes() {
        if url.len() >= MAX_PATH {
            url.push('…');
            break;
        }
        if byte.is_ascii_graphic() && !b"%?#".contains(&byte) {
            url.push(char::from(byte));
        } else {
            let _ = write!(url, "%{byte:02X}");
        }
    }
    url
}

#[cfg(test)]
mod tests {
    use moatvm_log::Reader;

    use super::*;

    /// What is shown of a log with these lines, each without its time and its braces.
    fn shown(args: &LogArgs, lines: &[&str], end: &Next) -> String {
        let mut log = String::new();
        for (minute, line) in lines.iter().enumerate() {
            let _ = writeln!(log, r#"{{"time":"2026-12-26T20:{minute:02}:03.456Z",{line}}}"#);
        }
        shown_as_it_is(args, &log, end)
    }

    fn shown_as_it_is(args: &LogArgs, log: &str, end: &Next) -> String {
        let (mut reader, mut view, mut out) = (Reader::new(log.as_bytes()), View::new(args, "4be1c0"), Vec::new());
        while let Some(line) = reader.next_line().expect("read") {
            view.show(&Next::Line(Box::new(line)), &mut out).expect("write");
        }
        view.show(end, &mut out).expect("write");
        String::from_utf8(out).expect("UTF-8")
    }

    const RUNS: Next = Next::End {
        alive: true,
        cut_off: true,
    };
    const DEAD: Next = Next::End {
        alive: false,
        cut_off: true,
    };
    const OVER: Next = Next::End {
        alive: false,
        cut_off: false,
    };

    const LINES: [&str; 24] = [
        r#""event":"session","name":"4be1c0","image":"sha256:3f0c1d9a77b2ff","base":"0e5cbc8aaaaa","mode":"deny","presets":["anthropic","npm"],"rules":1,"agent":"claude","repository":"/home/jane/app""#,
        r#""event":"dns","name":"registry.npmjs.org","type":"A","answer":"proxy""#,
        r#""event":"request","id":1,"method":"GET","scheme":"https","host":"registry.npmjs.org","path":"/left pad","decision":"allow","reason":"npm""#,
        r#""event":"response","id":1,"status":200,"sent":0,"received":2150"#,
        r#""event":"response","id":2,"status":null,"sent":0,"received":0,"error":"the response broke off""#,
        r#""event":"dns","name":"example.com","type":"A","answer":"denied""#,
        r#""event":"dns","name":"example.com","type":"TYPE7","answer":"refused""#,
        r#""event":"dns","name":"registry.npmjs.org","type":"AAAA","answer":"empty""#,
        r#""event":"dns_invalid","reason":"too long""#,
        r#""event":"dns_dropped","queries":7"#,
        r#""event":"request","id":3,"method":"PUT","scheme":"https","host":"registry.npmjs.org","path":"/a","decision":"deny","reason":"npm""#,
        r#""event":"request","id":4,"method":"CONNECT","scheme":"http","host":null,"path":null,"decision":"deny","reason":"CONNECT inside of TLS""#,
        r#""event":"connection_denied","host":"a.example","reason":"the policy does not allow this host""#,
        r#""event":"connection_denied","host":null,"reason":"not a TLS handshake""#,
        r#""event":"question","id":1,"asks":"send","host":"a.example""#,
        r#""event":"answer","id":1,"answer":"session""#,
        r#""event":"question","id":2,"asks":"upload","host":null"#,
        r#""event":"packet","reason":"denied","protocol":6,"destination":"192.168.1.10","port":22"#,
        r#""event":"packet","reason":"spoofed","protocol":47,"destination":"192.168.1.10""#,
        r#""event":"teleport","to":"the moon""#,
        r#""event":"firewall","denied":3,"spoofed":1"#,
        r#""event":"response","id":5,"status":null,"sent":2000,"received":0,"error":"a.example resolves to 10.0.0.1","denied":true"#,
        r#""event":"setup","step":"scripts/setup.sh","exit":3"#,
        r#""event":"end","exit":0,"branch":"moat/4be1c0","commit":"00""#,
    ];

    #[test]
    fn every_event_has_a_line() {
        let want = "\
session 4be1c0, 2026-12-26 20:00:03 UTC, claude in /home/jane/app, from commit 0e5cbc8, image 3f0c1d9a77b2, mode deny, presets anthropic, npm, 1 rule
20:01:03  dns     A registry.npmjs.org                                proxy
20:02:03  allow   #1 GET https://registry.npmjs.org/left%20pad        npm
20:03:03          #1 200, 0 B sent, 2.1 KiB received
20:04:03          #2 no response, 0 B sent, 0 B received, the response broke off
20:05:03  dns     A example.com                                       denied
20:06:03  dns     TYPE7 example.com                                   refused
20:07:03  dns     AAAA registry.npmjs.org                             empty
20:08:03  dns     not a valid query                                   too long
20:09:03  dns     7 queries dropped                                   too many at once
20:10:03  deny    #3 PUT https://registry.npmjs.org/a                 npm
20:11:03  deny    #4 CONNECT http://?                                 CONNECT inside of TLS
20:12:03  deny    connection to a.example                             the policy does not allow this host
20:13:03  deny    connection to an unknown host                       not a TLS handshake
20:14:03  ask     question 1: send to a.example
20:15:03  answer  question 1: yes, for the session
20:16:03  ask     question 2: send more than the limit
20:17:03  packet  tcp 192.168.1.10:22                                 denied
20:18:03  packet  protocol 47 192.168.1.10                            forged source address
20:19:03  ?       {\"time\":\"2026-12-26T20:19:03.456Z\",\"event\":\"teleport\",\"to\":\"the\\u0020moon\"}
20:20:03  packet  in the whole session 3 denied, 1 with a forged source address
20:21:03  deny    #5 no response, 2.0 KiB sent, 0 B received, a.example resolves to 10.0.0.1
20:22:03  setup   scripts/setup.sh                                    exit code 3
ended 20:23:03 with exit code 0, branch moat/4be1c0
";
        assert_eq!(shown(&LogArgs::default(), &LINES, &OVER), want);

        let denied = LogArgs {
            denied: true,
            ..LogArgs::default()
        };
        let stopped = |line: &&str| {
            let allowed = [
                "  allow ",
                "         #",
                "proxy",
                "empty",
                " ask ",
                " answer ",
                " setup ",
            ];
            !allowed.iter().any(|part| line.contains(part))
        };
        let want: Vec<_> = want.lines().filter(stopped).collect();
        assert_eq!(want.len(), 15, "{want:#?}");
        assert_eq!(shown(&denied, &LINES, &OVER).lines().collect::<Vec<_>>(), want);
    }

    #[test]
    fn json_is_as_it_is_in_the_file() {
        let mut args = LogArgs {
            json: true,
            ..LogArgs::default()
        };
        let line = |line: &str| format!("{{\"time\":\"2026-12-26T20:00:03.456Z\",{line}}}\n");
        let hostile = line(r#""event":"dns","name":"\u001b[2J","type":"A","answer":"proxy""#);
        let denial = line(LINES[10]);
        let log = format!("{hostile}half a line\n{denial}{{");
        assert_eq!(shown_as_it_is(&args, &log, &DEAD), format!("{hostile}{denial}"));
        args.denied = true;
        assert_eq!(shown_as_it_is(&args, &log, &DEAD), denial);
        assert_eq!(shown(&args, &LINES, &OVER).lines().count(), 13);
    }

    #[test]
    fn the_last_line_says_how_it_ended() {
        let args = LogArgs::default();
        let last = |lines: &[&str], end| {
            let text = shown(&args, lines, end);
            let lines: Vec<_> = text.lines().rev().take(2).map(str::to_owned).collect();
            lines.join("\n")
        };
        assert!(last(&LINES[..2], &RUNS).starts_with("session 4be1c0 is still running\n20:01"));
        let words = "what Moat said about it: moat attach 4be1c0";
        assert_eq!(
            shown(&args, &[], &DEAD),
            format!("the last line is not complete\nsession 4be1c0 was killed or has failed\n{words}\n")
        );
        assert_eq!(
            last(&[], &OVER),
            format!("{words}\nsession 4be1c0 was killed or has failed")
        );
        assert!(last(&LINES, &RUNS).starts_with("ended "), "it is just cleaning up");
        let end = r#""event":"end","exit":null,"branch":null,"commit":null"#;
        assert_eq!(
            shown(&args, &[end], &OVER),
            "2026-12-26 UTC\nended 20:00:03 without an exit code, nothing new\n"
        );
        let end = r#""event":"end","exit":0,"branch":null,"commit":null,"failed":true"#;
        assert_eq!(
            last(&[end], &OVER),
            format!("{words}\nended 20:00:03 with exit code 0, but its work could not be taken over")
        );
    }

    #[test]
    fn a_new_day_is_shown() {
        let log = r#"{"time":"2026-12-26T23:59:59.000Z","event":"dns_dropped","queries":1}
{"time":"2026-12-27T00:00:01.000Z","event":"dns_dropped","queries":1}
broken
{"time":"2026-12-27T00:00:02.000Z","event":"dns_dropped","queries":1}
"#;
        let text = shown_as_it_is(&LogArgs::default(), log, &RUNS);
        let starts: Vec<_> = text
            .lines()
            .map(|line| line.split("  ").next().unwrap_or_default())
            .collect();
        assert_eq!(
            starts,
            [
                "2026-12-26 UTC",
                "23:59:59",
                "2026-12-27 UTC",
                "00:00:01",
                "line 3 cannot be read: it is not an event",
                "00:00:02",
                "session 4be1c0 is still running",
            ]
        );
    }

    /// Whatever the guest puts anywhere, it stays in its line and cannot drive the terminal.
    #[test]
    fn values_of_the_guest_do_nothing_to_the_terminal() {
        let hostile = r"/\u001b[2J\u009b1A\r\n20:15:02  allow\u202e\u2066\u0000\u007f\u0085";
        for line in LINES {
            // Every text in the line but the names of the fields and those that have to be what they are.
            let mut parts: Vec<_> = line.split('"').map(str::to_owned).collect();
            let fixed = ["event", "answer", "asks", "decision", "destination"];
            for at in (5..parts.len()).step_by(2) {
                let is_value = !parts[at + 1].starts_with(':');
                let of_packet = parts[3] == "packet";
                if is_value && !of_packet && !fixed.contains(&parts[at - 2].as_str()) {
                    parts[at] = hostile.to_owned();
                }
            }
            let changed = parts.join("\"");
            let text = shown(&LogArgs::default(), &[&changed], &RUNS);
            assert!(!text.contains("cannot be read"), "{changed}: {text}");
            // Without a first line that has the date, there is one for it. The last one is about the session.
            let lines = if line == LINES[0] || line == LINES[23] { 2 } else { 3 };
            assert!(text.lines().count() <= lines, "{text}");
            let bad = |c: char| c != '\n' && (c.is_control() || ('\u{2028}'..='\u{2069}').contains(&c));
            assert!(!text.contains(bad), "{text:?}");
        }
        assert_eq!(url_path("/a  b\u{3000}\u{1b}%20?#"), "/a%20%20b%E3%80%80%1B%2520%3F%23");
        let long = url_path(&"/".repeat(8192));
        assert_eq!((long.chars().count(), long.chars().last()), (MAX_PATH + 1, Some('…')));
    }
}
