//! The commands for sessions that run already: `moat ls`, `attach`, `exec`, `pull` and `stop`. They talk to the session
//! process and need no root.

use std::io::{self, Write};

use moatvm_session::client::{self, Found, Running};
use moatvm_session::{Error, Info, Key, User, Viewed, printable};

use crate::cli::{EXIT_MOAT, EXIT_OK};
use crate::run::{describe, state};

/// The variable with the key that opens the menu.
const KEY: &str = "MOAT_KEY";

/// Everything Moat itself says goes to standard error: standard output belongs to programs in the VM.
pub fn say(text: &str) {
    for line in text.lines() {
        // Not eprintln!, which panics when the terminal is gone.
        let _ = writeln!(io::stderr(), "moat: {line}");
    }
}

/// The key that opens Moat's menu while the agent has the terminal.
pub fn key() -> Result<Key, Error> {
    match std::env::var(KEY) {
        Ok(name) if !name.is_empty() => name.parse().map_err(|e| Error::Invalid(format!("{KEY}: {e}"))),
        _ => Ok(Key::default()),
    }
}

/// Who uses the sessions. With `sudo` these commands go on without root: they work with files that belong to the user.
fn user() -> Result<User, Error> {
    User::current()?.without_root()
}

/// `moat ls`: a line for each session.
pub fn list(out: &mut dyn Write) -> Result<u8, Error> {
    let sessions = client::sessions(&state()?, &user()?);
    let rows: Vec<_> = sessions
        .iter()
        .map(|session| row(&session.name, session.info()))
        .collect();
    write_table(out, &rows).map_err(|source| Error::Io {
        what: "write the list".to_owned(),
        source,
    })?;
    Ok(EXIT_OK)
}

type Row = [String; 5];

fn row(name: &str, info: Result<Info, Error>) -> Row {
    match info {
        Ok(info) => [
            name.to_owned(),
            info.agent,
            info.state.to_string(),
            duration(info.seconds),
            printable(&info.repository.to_string_lossy()),
        ],
        Err(e) => [
            name.to_owned(),
            "?".to_owned(),
            "?".to_owned(),
            "?".to_owned(),
            e.to_string(),
        ],
    }
}

fn write_table(out: &mut dyn Write, rows: &[Row]) -> io::Result<()> {
    let header = ["SESSION", "AGENT", "STATE", "SINCE", "REPOSITORY"].map(str::to_owned);
    let rows: Vec<_> = std::iter::once(&header).chain(rows).collect();
    let width = |column: usize| rows.iter().map(|row| row[column].chars().count()).max().unwrap_or(0);
    let widths: [usize; 5] = std::array::from_fn(width);
    for row in rows {
        let line: String = row
            .iter()
            .zip(widths)
            .map(|(cell, width)| format!("{cell:width$}  "))
            .collect();
        writeln!(out, "{}", line.trim_end())?;
    }
    Ok(())
}

fn duration(seconds: u64) -> String {
    match (seconds / 60, seconds / 3600) {
        (0, _) => format!("{seconds}s"),
        (minutes, 0) => format!("{minutes}m"),
        (minutes, hours) => format!("{hours}h{:02}m", minutes % 60),
    }
}

/// `moat attach`
pub fn attach(name: Option<&str>) -> Result<u8, Error> {
    let key = key()?;
    with_session(name, EXIT_OK, |session, _| session.attach(key).map(Viewed::code))
}

/// `moat stop`
pub fn stop(name: Option<&str>) -> Result<u8, Error> {
    with_session(name, EXIT_OK, |session, _| {
        say(&format!("stopping session {}", session.name));
        Ok(match session.stop()? {
            // Its work may not have come back.
            Viewed::Ended(EXIT_MOAT) => EXIT_MOAT,
            // The code is that of the agent, which was told to end.
            Viewed::Ended(_) => EXIT_OK,
            left @ Viewed::Left(_) => left.code(),
        })
    })
}

/// `moat exec`
pub fn exec(name: Option<&str>, args: Vec<String>) -> Result<u8, Error> {
    with_session(name, EXIT_MOAT, |session, _| Ok(session.exec(args)?.code))
}

/// `moat pull`
pub fn pull(name: Option<&str>) -> Result<u8, Error> {
    with_session(name, EXIT_MOAT, |session, user| {
        let (result, notes) = session.pull(user)?;
        match result {
            Some(result) => say(&describe(&result)),
            None => say("the agent has not committed anything yet"),
        }
        for note in notes {
            say(&note);
        }
        Ok(EXIT_OK)
    })
}

/// Does something with a session that runs. Of one that has ended it shows what it said last: that is what has become of
/// the work. `ended` is the exit code then.
fn with_session(
    name: Option<&str>,
    ended: u8,
    run: impl FnOnce(Running, &User) -> Result<u8, Error>,
) -> Result<u8, Error> {
    let user = user()?;
    match client::find(&state()?, &user, name)? {
        Found::Running(session) => run(session, &user),
        Found::Ended { name, words } => {
            say(&format!("session {name} has ended. It said:"));
            say(&words);
            Ok(ended)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_are_shown_as_a_table() {
        let row = |cells: [&str; 5]| cells.map(str::to_owned);
        let rows = [
            row(["3f9a2c", "claude", "attached", "5m", "/home/jane/project"]),
            row(["b20c11", "claude", "no terminal", "1h02m", "/srv/x"]),
        ];
        let mut out = Vec::new();
        write_table(&mut out, &rows).expect("write");
        let want = "\
SESSION  AGENT   STATE        SINCE  REPOSITORY
3f9a2c   claude  attached     5m     /home/jane/project
b20c11   claude  no terminal  1h02m  /srv/x
";
        assert_eq!(String::from_utf8(out).expect("text"), want);
    }

    #[test]
    fn durations_are_short() {
        for (seconds, want) in [
            (0, "0s"),
            (59, "59s"),
            (60, "1m"),
            (3599, "59m"),
            (3720, "1h02m"),
            (360_000, "100h00m"),
        ] {
            assert_eq!(duration(seconds), want);
        }
    }
}
