//! The commands for sessions that run already: `moat ls`, `attach`, `exec`, `pull` and `stop`. They talk to the session
//! process.

use std::io::Write;
use std::time::Duration;

use moatvm_session::client::{self, Found, Running};
use moatvm_session::logs::{self, Logged};
use moatvm_session::tell;
use moatvm_session::{Error, Info, Key, Label, Names, Usage, User, Viewed, printable, units};

use crate::cli::{EXIT_MOAT, EXIT_OK};
use crate::run::describe;
use crate::table;

/// The variable with the key that opens the menu.
const KEY: &str = "MOAT_KEY";
/// How long `moat ls` looks how much of the CPUs the VMs take.
const LOOK: Duration = Duration::from_millis(250);

/// Everything Moat itself says goes to standard error: standard output belongs to programs in the VM.
pub fn say(text: &str) {
    tell::plain(text);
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
    let state = User::current()?.state()?;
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
            row(session.names(), info, later)
        })
        .collect();
    let mut header = HEADER.to_vec();
    if all {
        // Asked for after the sessions that run: so none that ends meanwhile is missing.
        add_logs(&mut header, &mut rows, &logs::all(&state));
    }
    without_empty_names(&mut header, &mut rows);
    table::write(out, &header, &rows).map_err(|source| Error::Io {
        what: "write the list".to_owned(),
        source,
    })?;
    Ok(EXIT_OK)
}

const HEADER: [&str; 8] = [
    "SESSION",
    "NAME",
    "AGENT",
    "STATE",
    "SINCE",
    "CPU",
    "MEMORY",
    "REPOSITORY",
];

/// Leaves out the names from the user if no session has one.
fn without_empty_names(header: &mut Vec<&str>, rows: &mut [Vec<String>]) {
    if rows.iter().all(|row| row[1] == "-") {
        header.remove(1);
        for row in rows {
            row.remove(1);
        }
    }
}

fn shown_label(label: Option<&Label>) -> String {
    label.map_or_else(|| "-".to_owned(), Label::to_string)
}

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
            log.map_or_else(missing, |log| units::size(log.bytes)),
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
        row[1] = shown_label(log.label.as_ref());
        row[2] = shown(&log.agent);
        row[3] = "ended".to_owned();
        row.splice(at..at + 2, more(Some(log)));
        row[at + 2] = shown(&log.repository);
        rows.push(row);
    }
}

/// `later` is what the VM has taken a while after `info`.
fn row(names: Names<'_>, info: Result<Info, Error>, later: Option<Usage>) -> Vec<String> {
    let (name, label) = (names.name.to_owned(), shown_label(names.label));
    match info {
        Ok(info) => vec![
            name,
            label,
            info.agent,
            match info.questions {
                0 => info.state.to_string(),
                1 => format!("{}, 1 question", info.state),
                more => format!("{}, {more} questions", info.state),
            },
            units::duration(info.seconds),
            info.usage
                .zip(later)
                .and_then(|(before, after)| after.cpu_since(&before))
                .unwrap_or_else(|| "-".to_owned()),
            info.usage.map_or_else(|| "-".to_owned(), |usage| usage.memory()),
            printable(&info.repository.to_string_lossy()),
        ],
        Err(e) => vec![
            name,
            label,
            "?".to_owned(),
            "?".to_owned(),
            "?".to_owned(),
            "?".to_owned(),
            "?".to_owned(),
            e.to_string(),
        ],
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
        say(&format!("stopping session {}", session.names()));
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
pub fn with_session(
    name: Option<&str>,
    ended: u8,
    run: impl FnOnce(Running, &User) -> Result<u8, Error>,
) -> Result<u8, Error> {
    let user = User::current()?;
    match client::find(&user.state()?, name)? {
        Found::Running(session) => run(session, &user),
        Found::Ended { name, label, words } => {
            let names = Names::new(&name, label.as_ref());
            say(&format!("session {names} has ended. It said:"));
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
            label: None,
            alive,
            bytes,
            started: started.map(|time| Time::try_from(time.to_owned()).expect("time")),
            agent: started.and(text("codex")),
            repository: started.and(text("/srv/\u{1b}[2Jx")),
        };
        let mut rows = [["4be1c0", "attached"], ["5ce1c0", "ending"]]
            .map(|[name, state]| {
                [
                    name,
                    "-",
                    "claude",
                    state,
                    "5m",
                    "135%",
                    "2.6 of 4.0 GiB",
                    "/home/jane/app",
                ]
                .map(str::to_owned)
                .to_vec()
            })
            .to_vec();
        let mut header = HEADER.to_vec();
        let mut logs = [
            log("4be1c0", true, 2150, Some("2026-12-26T20:14:03.000Z")),
            log("00000a", true, 0, None),
            // It has ended since the list of those that run was made.
            log("5ce1c0", false, 5, Some("2026-12-26T19:14:03.000Z")),
            log("a07f3e", false, 1 << 30, Some("2026-12-25T08:01:02.000Z")),
            log("00000b", false, 0, None),
        ];
        let running = rows.clone();
        add_logs(&mut header, &mut rows, &logs);
        without_empty_names(&mut header, &mut rows);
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

        // One name is enough, also if its session has ended.
        logs[3].label = Some("fix-login".parse().expect("a name"));
        let (mut header, mut rows) = (HEADER.to_vec(), running);
        add_logs(&mut header, &mut rows, &logs);
        without_empty_names(&mut header, &mut rows);
        assert_eq!(header[..3], ["SESSION", "NAME", "AGENT"]);
        assert_eq!(rows[0][..4], ["4be1c0", "-", "claude", "attached"]);
        assert_eq!(rows[2][..4], ["a07f3e", "fix-login", "codex", "ended"]);
        assert!(rows.iter().all(|row| row.len() == header.len()));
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
    fn a_session_without_numbers_has_a_row_too() {
        let info = |usage| Info {
            name: "3f9a2c".to_owned(),
            label: None,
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
        let label = "fix-login".parse().expect("a name");
        let names = Names::new("3f9a2c", Some(&label));
        let cells = |info, later| row(names, info, later)[3..].join("|");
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
        let broken = row(names, Err(Error::Session("another version".to_owned())), None);
        assert_eq!(broken[1..], ["fix-login", "?", "?", "?", "?", "?", "another version"]);
    }
}
