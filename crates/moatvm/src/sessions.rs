//! The commands for sessions that run already: `moat ls`, `attach`, `exec`, `pull` and `stop`. They talk to the session
//! process.

use std::io::{self, Write};

use moatvm_session::client::{self, Found, Running};
use moatvm_session::{Error, Info, Key, User, Viewed, printable};

use crate::cli::{EXIT_MOAT, EXIT_OK};
use crate::run::{describe, state};
use crate::table;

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

/// `moat ls`: a line for each session.
pub fn list(out: &mut dyn Write) -> Result<u8, Error> {
    let sessions = client::sessions(&state(&User::current()?)?);
    let rows: Vec<_> = sessions
        .iter()
        .map(|session| row(&session.name, session.info()))
        .collect();
    let header = ["SESSION", "AGENT", "STATE", "SINCE", "REPOSITORY"];
    table::write(out, &header, &rows).map_err(|source| Error::Io {
        what: "write the list".to_owned(),
        source,
    })?;
    Ok(EXIT_OK)
}

fn row(name: &str, info: Result<Info, Error>) -> Vec<String> {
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
            printable(&info.repository.to_string_lossy()),
        ],
        Err(e) => vec![
            name.to_owned(),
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
