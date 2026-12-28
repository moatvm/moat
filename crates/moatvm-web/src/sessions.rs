//! What can be asked about the sessions without looking at one: the list, the logs, the end. All of this blocks.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use moatvm_session::client::{self, Found, Running};
use moatvm_session::logs::text::Text;
use moatvm_session::logs::{self, Next};
use moatvm_session::{Error, Info, Label, State, Usage, printable, units};
use serde::Serialize;

/// How many lines of a log are shown: the last ones.
const MAX_LINES: usize = 2000;
/// The least time over which it is said how much of the CPUs a VM takes.
const LOOK: Duration = Duration::from_millis(500);

/// A session in the list, in words.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Listed {
    name: String,
    /// What the user calls it.
    label: Option<Label>,
    #[serde(flatten)]
    state: Known,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum Known {
    Info {
        agent: String,
        state: String,
        /// Whether it can be shown here, and whether it is shown somewhere now.
        opens: bool,
        attached: bool,
        questions: usize,
        since: String,
        cpu: Option<String>,
        memory: Option<String>,
        repository: String,
    },
    /// It did not say how it is.
    Error { error: String },
}

/// The end of a log.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Log {
    lines: VecDeque<String>,
    /// How many lines come before that.
    left_out: usize,
}

/// What the VMs have taken before.
#[derive(Default)]
pub struct Usages(Mutex<HashMap<String, Usage>>);

impl Usages {
    /// What a session has taken of the CPUs since somebody asked last.
    fn cpu(&self, name: &str, now: Usage) -> Option<String> {
        let mut usages = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let before = usages.get(name).copied();
        if before.is_none_or(|before| now.at.saturating_sub(before.at) >= LOOK) {
            usages.insert(name.to_owned(), now);
        }
        now.cpu_since(&before?)
    }

    fn keep(&self, sessions: &[Running]) {
        let mut usages = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        usages.retain(|name, _| sessions.iter().any(|session| session.name == *name));
    }
}

/// The running sessions.
pub fn list(state: &Path, usages: &Usages) -> Vec<Listed> {
    let sessions = client::sessions(state);
    usages.keep(&sessions);
    // At the same time: one that does not answer holds up nobody but itself.
    let infos: Vec<_> = thread::scope(|scope| {
        let threads: Vec<_> = sessions.iter().map(|session| scope.spawn(|| session.info())).collect();
        threads.into_iter().map(|thread| thread.join().ok()).collect()
    });
    let known = |session: &Running, info: Option<Result<Info, Error>>| match info {
        Some(Ok(info)) => describe(&info, usages),
        Some(Err(e)) => Known::Error { error: e.to_string() },
        None => Known::Error {
            error: format!("session {}: it cannot be understood", session.names()),
        },
    };
    sessions
        .iter()
        .zip(infos)
        .map(|(session, info)| Listed {
            name: session.name.clone(),
            label: session.label.clone(),
            state: known(session, info),
        })
        .collect()
}

/// The environment of the agent, which is in the [`Info`] as well, goes nowhere.
fn describe(info: &Info, usages: &Usages) -> Known {
    Known::Info {
        agent: printable(&info.agent),
        state: info.state.to_string(),
        opens: matches!(info.state, State::Attached | State::Detached),
        attached: info.state == State::Attached,
        questions: info.questions,
        since: units::duration(info.seconds),
        cpu: info.usage.and_then(|usage| usages.cpu(&info.name, usage)),
        memory: info.usage.map(|usage| usage.memory()),
        repository: printable(&info.repository.to_string_lossy()),
    }
}

/// Whether something is called like a session. Everything else finds none.
fn is_name(name: &str) -> bool {
    name.len() == 6 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn running(state: &Path, name: &str) -> Option<Running> {
    client::sessions(state).into_iter().find(|session| session.name == name)
}

/// What a session that has ended said last. `None` if there is none.
pub fn words(state: &Path, name: &str) -> Option<String> {
    if !is_name(name) {
        return None;
    }
    match client::find(state, Some(name)) {
        Ok(Found::Ended { words, .. }) => Some(words),
        _ => None,
    }
}

pub fn log(state: &Path, name: &str, denied: bool) -> Result<Log, Error> {
    if !is_name(name) {
        return Err(Error::Invalid(format!("there is no session {}", printable(name))));
    }
    let mut reading = logs::open(state, Some(name), false)?;
    let name = reading.name.clone();
    let mut text = Text::new(&name, denied);
    let mut log = Log {
        lines: VecDeque::new(),
        left_out: 0,
    };
    loop {
        let next = reading.next_line()?;
        let mut out = Vec::new();
        // Memory takes everything.
        let _ = text.show(&next, &mut out);
        for line in String::from_utf8_lossy(&out).lines() {
            if log.lines.len() == MAX_LINES {
                log.lines.pop_front();
                log.left_out += 1;
            }
            log.lines.push_back(line.to_owned());
        }
        if matches!(next, Next::End { .. }) {
            return Ok(log);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(cpu: u64, at: u64) -> Usage {
        Usage {
            cpu: Duration::from_millis(cpu),
            at: Duration::from_millis(at),
            memory: 0,
            memory_size: 1,
        }
    }

    #[test]
    fn the_cpus_are_measured_between_two_looks() {
        let usages = Usages::default();
        let cpu = |cpu, at| usages.cpu("3f9a2c", usage(cpu, at));
        assert_eq!(cpu(0, 1000), None);
        assert_eq!(cpu(1000, 2000).as_deref(), Some("100%"));
        // Two browsers do not take the time away from each other.
        assert_eq!(cpu(1100, 2100).as_deref(), Some("100%"));
        assert_eq!(cpu(1250, 2500).as_deref(), Some("50%"));
        usages.keep(&[]);
        assert_eq!(cpu(1250, 3000), None);
    }

    #[test]
    fn a_name_is_not_a_path() {
        let state = Path::new("/nonexistent");
        for name in ["", "..", "../../x", "3f9a2", "3f9a2c1", "3f9a2g", "3f9a2/"] {
            assert!(!is_name(name), "{name}");
            assert!(log(state, name, false).is_err(), "{name}");
            assert_eq!(words(state, name), None);
        }
        assert!(is_name("3f9a2c"));
    }
}
