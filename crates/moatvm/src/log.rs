//! `moat log`: what a session did, for people or as it is in the file. And `moat log prune`.
//!
//! Much of a log comes from the guest. [`Text`] makes sure that it does nothing to the terminal, and in the file it is
//! escaped.

use std::io::{self, BufWriter, Write};
use std::time::Duration;

use moatvm_log::{Content, Line};
use moatvm_session::logs::text::Text;
use moatvm_session::logs::{self, Next};
use moatvm_session::units::size;
use moatvm_session::{Error, User};

use crate::cli::EXIT_OK;
use crate::sessions::say;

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

/// `moat log`
pub fn show(args: &LogArgs, out: &mut dyn Write) -> Result<u8, Error> {
    let mut log = logs::open(&User::current()?.state()?, args.session.as_deref(), args.follow)?;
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
    let pruned = logs::prune(&User::current()?.state()?, older_than)?;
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
enum View<'a> {
    Text(Text<'a>),
    Json(Json),
}

/// The lines as they are in the file.
struct Json {
    denied: bool,
    /// The number of the last line.
    number: u64,
}

impl<'a> View<'a> {
    fn new(args: &LogArgs, name: &'a str) -> Self {
        let denied = args.denied;
        if args.json {
            Self::Json(Json { denied, number: 0 })
        } else {
            Self::Text(Text::new(name, denied))
        }
    }

    fn show(&mut self, next: &Next, out: &mut dyn Write) -> io::Result<()> {
        match self {
            Self::Text(text) => text.show(next, out),
            Self::Json(json) => json.show(next, out),
        }
    }
}

impl Json {
    fn show(&mut self, next: &Next, out: &mut dyn Write) -> io::Result<()> {
        match next {
            Next::Line(line) => self.line(line, out),
            Next::Quiet => Ok(()),
            Next::End { alive, cut_off } => {
                // While a session writes, that is nothing special.
                if *cut_off && !alive {
                    say("the last line is left out: it is not complete");
                }
                Ok(())
            }
        }
    }

    fn line(&mut self, line: &Line, out: &mut dyn Write) -> io::Result<()> {
        self.number += 1;
        match &line.content {
            // A program that reads this may give up on it.
            Content::Broken(why) => {
                say(&format!("line {} is left out: {why}", self.number));
                Ok(())
            }
            Content::Event(_, entry) if self.denied && !entry.is_denial() => Ok(()),
            // One that is not known could be about something that was stopped.
            Content::Event(..) | Content::Unknown(_) => writeln!(out, "{}", line.text),
        }
    }
}

#[cfg(test)]
mod tests {
    use moatvm_log::Reader;

    use super::*;

    #[test]
    fn json_is_as_it_is_in_the_file() {
        let shown = |denied, log: &str| {
            let args = LogArgs {
                json: true,
                denied,
                ..LogArgs::default()
            };
            let (mut reader, mut view, mut out) = (Reader::new(log.as_bytes()), View::new(&args, "4be1c0"), Vec::new());
            while let Some(line) = reader.next_line().expect("read") {
                view.show(&Next::Line(Box::new(line)), &mut out).expect("write");
            }
            let end = Next::End {
                alive: false,
                cut_off: true,
            };
            view.show(&end, &mut out).expect("write");
            String::from_utf8(out).expect("UTF-8")
        };
        let line = |line: &str| format!("{{\"time\":\"2026-12-26T20:00:03.456Z\",{line}}}\n");
        let hostile = line(r#""event":"dns","name":"\u001b[2J","type":"A","answer":"proxy""#);
        let denial = line(r#""event":"connection_denied","host":null,"reason":"not a TLS handshake""#);
        let unknown = line(r#""event":"teleport","to":"the moon""#);
        let log = format!("{hostile}half a line\n{denial}{unknown}{{");
        assert_eq!(shown(false, &log), format!("{hostile}{denial}{unknown}"));
        assert_eq!(shown(true, &log), format!("{denial}{unknown}"));
    }
}
