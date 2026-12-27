//! The commands for sessions that run already: `moat ls`, `attach`, `exec`, `pull` and `stop`. They talk to the session
//! process.

use std::io::{self, Write};
use std::time::Duration;

use moatvm_session::client::{self, Found, Running};
use moatvm_session::logs::{self, Logged};
use moatvm_session::{Error, Info, Key, Usage, User, Viewed, printable};

use crate::cli::{EXIT_MOAT, EXIT_OK};
use crate::run::{describe, state};
use crate::table;

/// The variable with the key that opens the menu.
const KEY: &str = "MOAT_KEY";
/// How long `moat ls` looks how much of the CPUs the VMs take.
const LOOK: Duration = Duration::from_millis(250);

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

/// `moat ls`: a line for each session. With `all` also for those that have ended and still have a log.
pub fn list(all: bool, out: &mut dyn Write) -> Result<u8, Error> {
    let state = state(&User::current()?)?;
    let sessions = client::sessions(&state);
    let infos: Vec<_> = sessions.iter().map(Running::info).collect();
    let is_measured = |info: &Result<Info, Error>| info.as_ref().is_ok_and(|info| info.usage.is_some());
    if infos.iter().any(is_measured) {
        std::thread::sleep(LOOK);
    }
    let mut rows: Vec<_> = sessions
        .iter()
        .zip(infos)
        .map(|(session, info)| {
            // One that has ended meanwhile is shown as it was.
            let later = is_measured(&info).then(|| session.info().ok()?.usage).flatten();
            row(&session.name, info, later)
        })
        .collect();
    let mut header = HEADER.to_vec();
    if all {
        // Asked for after the sessions that run: so none that ends meanwhile is missing.
        add_logs(&mut header, &mut rows, &logs::all(&state));
    }
    table::write(out, &header, &rows).map_err(|source| Error::Io {
        what: "write the list".to_owned(),
        source,
    })?;
    Ok(EXIT_OK)
}

const HEADER: [&str; 7] = ["SESSION", "AGENT", "STATE", "SINCE", "CPU", "MEMORY", "REPOSITORY"];

/// Adds the sessions that have ended, and to all when they started and how large their logs are.
fn add_logs(header: &mut Vec<&str>, rows: &mut Vec<Vec<String>>, logs: &[Logged]) {
    let missing = || "-".to_owned();
    // Before the repository, which can be long.
    let at = header.len() - 1;
    header.splice(at..at, ["STARTED (UTC)", "LOG"]);
    let more = |log: Option<&Logged>| {
        let started = log.and_then(|log| log.started.as_ref());
        [
            started.map_or_else(missing, |time| format!("{} {}", time.date(), time.clock())),
            log.map_or_else(missing, |log| table::size(log.bytes)),
        ]
    };
    for row in rows.iter_mut() {
        let log = logs.iter().find(|log| log.name == row[0]);
        row.splice(at..at, more(log));
    }
    let running: Vec<_> = rows.iter().map(|row| row[0].clone()).collect();
    for log in logs {
        // One that lives and is not in the list is just starting or ending.
        if log.alive || running.contains(&log.name) {
            continue;
        }
        let shown = |text: &Option<String>| text.as_deref().map_or_else(missing, printable);
        let mut row = vec![missing(); header.len()];
        row[0].clone_from(&log.name);
        row[1] = shown(&log.agent);
        row[2] = "ended".to_owned();
        row.splice(at..at + 2, more(Some(log)));
        row[at + 2] = shown(&log.repository);
        rows.push(row);
    }
}

/// `later` is what the VM has taken a while after `info`.
fn row(name: &str, info: Result<Info, Error>, later: Option<Usage>) -> Vec<String> {
    match info {
        Ok(info) => vec![
            name.to_owned(),
            info.agent,
            match info.questions {
                0 => info.state.to_string(),
                1 => format!("{}, 1 question", info.state),
                more => format!("{}, {more} questions", info.state),
            },
            table::duration(info.seconds),
            info.usage.zip(later).and_then(cpu).unwrap_or_else(|| "-".to_owned()),
            info.usage.map_or_else(|| "-".to_owned(), memory),
            printable(&info.repository.to_string_lossy()),
        ],
        Err(e) => vec![
            name.to_owned(),
            "?".to_owned(),
            "?".to_owned(),
            "?".to_owned(),
            "?".to_owned(),
            "?".to_owned(),
            e.to_string(),
        ],
    }
}

/// How much the VM has taken of the CPUs between two answers. One CPU is 100%.
fn cpu((before, after): (Usage, Usage)) -> Option<String> {
    let time = after.at.checked_sub(before.at).filter(|time| !time.is_zero())?;
    let taken = after.cpu.saturating_sub(before.cpu);
    Some(format!("{:.0}%", taken.as_secs_f64() / time.as_secs_f64() * 100.0))
}

/// Such as `2.6 of 4.0 GiB`.
fn memory(usage: Usage) -> String {
    let gib = |bytes: u64| bytes as f64 / f64::from(1 << 30);
    format!("{:.1} of {:.1} GiB", gib(usage.memory), gib(usage.memory_size))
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
    let user = User::current()?;
    match client::find(&state(&user)?, name)? {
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
    use moatvm_log::Time;

    use super::*;

    #[test]
    fn sessions_that_have_ended_are_listed_with_their_logs() {
        let text = |text: &str| Some(text.to_owned());
        let log = |name: &str, alive, bytes, started: Option<&str>| Logged {
            name: name.to_owned(),
            alive,
            bytes,
            started: started.map(|time| Time::try_from(time.to_owned()).expect("time")),
            agent: started.and(text("codex")),
            repository: started.and(text("/srv/\u{1b}[2Jx")),
        };
        let mut rows = [["4be1c0", "attached"], ["5ce1c0", "ending"]]
            .map(|[name, state]| {
                [name, "claude", state, "5m", "135%", "2.6 of 4.0 GiB", "/home/jane/app"]
                    .map(str::to_owned)
                    .to_vec()
            })
            .to_vec();
        let mut header = HEADER.to_vec();
        let logs = [
            log("4be1c0", true, 2150, Some("2026-12-26T20:14:03.000Z")),
            log("00000a", true, 0, None),
            // It has ended since the list of those that run was made.
            log("5ce1c0", false, 5, Some("2026-12-26T19:14:03.000Z")),
            log("a07f3e", false, 1 << 30, Some("2026-12-25T08:01:02.000Z")),
            log("00000b", false, 0, None),
        ];
        add_logs(&mut header, &mut rows, &logs);
        let mut out = Vec::new();
        table::write(&mut out, &header, &rows).expect("write");
        let want = "\
SESSION  AGENT   STATE     SINCE  CPU   MEMORY          STARTED (UTC)        LOG      REPOSITORY
4be1c0   claude  attached  5m     135%  2.6 of 4.0 GiB  2026-12-26 20:14:03  2.1 KiB  /home/jane/app
5ce1c0   claude  ending    5m     135%  2.6 of 4.0 GiB  2026-12-26 19:14:03  5 B      /home/jane/app
a07f3e   codex   ended     -      -     -               2026-12-25 08:01:02  1.0 GiB  /srv/\\u{1b}[2Jx
00000b   -       ended     -      -     -               -                    0 B      -
";
        assert_eq!(String::from_utf8(out).expect("text"), want);
    }

    const GIB: u64 = 1 << 30;

    /// So much CPU time after so much time, in milliseconds.
    fn usage(cpu: u64, at: u64) -> Usage {
        Usage {
            cpu: Duration::from_millis(cpu),
            at: Duration::from_millis(at),
            memory: 2 * GIB + GIB * 6 / 10,
            memory_size: 4 * GIB,
        }
    }

    #[test]
    fn a_vm_takes_a_share_of_the_cpus() {
        let start = usage(10_000, 60_000);
        for (after, want) in [
            (usage(10_000, 60_250), Some("0%")),
            (usage(10_338, 60_250), Some("135%")),
            (usage(10_500, 60_250), Some("200%")),
            // Neither is possible, so nothing can be said about it.
            (usage(10_500, 60_000), None),
            (usage(10_500, 59_000), None),
            (usage(9_000, 60_250), Some("0%")),
        ] {
            assert_eq!(cpu((start, after)).as_deref(), want, "{after:?}");
        }
        assert_eq!(memory(start), "2.6 of 4.0 GiB");
        let empty = Usage { memory: 0, ..start };
        assert_eq!(memory(empty), "0.0 of 4.0 GiB");
    }

    #[test]
    fn a_session_without_numbers_has_a_row_too() {
        let info = |usage| Info {
            name: "3f9a2c".to_owned(),
            agent: "claude".to_owned(),
            state: moatvm_session::State::Detached,
            questions: 1,
            seconds: 480,
            repository: "/home/jane/\x1b[2J".into(),
            base: String::new(),
            object_format: String::new(),
            exec: Default::default(),
            usage,
        };
        let cells = |info, later| row("3f9a2c", info, later)[2..].join("|");
        let (first, later) = (usage(0, 0), usage(250, 250));
        let start = "detached, 1 question|8m";
        for (usage, later, want) in [
            (Some(first), Some(later), "100%|2.6 of 4.0 GiB"),
            // It has ended between the two answers.
            (Some(first), None, "-|2.6 of 4.0 GiB"),
            (None, None, "-|-"),
        ] {
            let cells = cells(Ok(info(usage)), later);
            assert!(cells.starts_with(&format!("{start}|{want}|/home/jane/")), "{cells}");
            assert!(!cells.contains('\x1b'), "{cells}");
        }
        let broken = row("3f9a2c", Err(Error::Session("another version".to_owned())), None);
        assert_eq!(broken[1..], ["?", "?", "?", "?", "?", "another version"]);
    }
}
