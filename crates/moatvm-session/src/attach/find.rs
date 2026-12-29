//! Finds the session that the user means, among those that run and those that have ended.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use moatvm_log::{Content, Entry, Reader};

use crate::attach::client::Running;
use crate::state::files;
use crate::state::label::{Fit, Label, Names};
use crate::{Error, Result, state};

/// A session of the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    Running(Running),
    /// It has ended, and these were its last words.
    Ended {
        name: String,
        label: Option<Label>,
        words: String,
    },
}

/// The running sessions, sorted by name.
pub fn sessions(state: &Path) -> Vec<Running> {
    let mut sessions: Vec<_> = files(state, &state::sockets(state))
        .into_iter()
        .map(|(name, socket)| Running {
            // Not from the session itself: one of another version of Moat does not say it.
            label: state::label(state, &name),
            name,
            socket,
        })
        .filter(Running::is_alive)
        .collect();
    sessions.sort_by(|a, b| a.name.cmp(&b.name));
    sessions
}

/// Finds a session by one of its names or the start of it, or by its branch. Without a name it is the only one that runs.
pub fn find(state: &Path, name: Option<&str>) -> Result<Found> {
    match choose(state, name, ".txt")? {
        Choice::Running(session) => Ok(Found::Running(session)),
        Choice::Ended { name, label, path } => {
            let words = fs::read_to_string(&path).map_err(|e| Error::io(&path.display().to_string(), e))?;
            Ok(Found::Ended { name, label, words })
        }
    }
}

/// A session that runs, or one that has ended and a file of it.
pub(crate) enum Choice {
    Running(Running),
    Ended {
        name: String,
        label: Option<Label>,
        path: PathBuf,
    },
}

impl Choice {
    fn names(&self) -> Names<'_> {
        match self {
            Self::Running(Running { name, label, .. }) | Self::Ended { name, label, .. } => {
                Names::new(name, label.as_ref())
            }
        }
    }
}

/// As [`find`]. What is left of a session that has ended is a file in `sessions/` with the ending `extension`.
///
/// A whole name comes before the start of one, and then a session that runs before those that have ended. So nobody ends
/// `fix-login-2` because `fix-login` has ended already.
pub(crate) fn choose(state: &Path, name: Option<&str>, extension: &str) -> Result<Choice> {
    let running = sessions(state);
    let Some(name) = name else {
        return only_one(running.into_iter().map(Choice::Running).collect()).unwrap_or_else(|| {
            Err(Error::Session(
                "no session is running. moat ls --all shows those that have ended".to_owned(),
            ))
        });
    };
    let wanted = name.strip_prefix("moat/").unwrap_or(name);
    // Nothing is the start of everything. A script has it when `moat run --detach` has failed.
    if wanted.is_empty() {
        return Err(Error::Session(
            "there is no session with an empty name. moat ls --all shows those there are".to_owned(),
        ));
    }
    let mut ended = Vec::new();
    for (file, path) in files(state, &state::logs(state)) {
        let Some(name) = file.strip_suffix(extension).filter(|name| state::label::is_name(name)) else {
            continue;
        };
        if !running.iter().any(|session| session.name == name) {
            let (name, label) = (name.to_owned(), label_in_log(state, name));
            ended.push(Choice::Ended { name, label, path });
        }
    }
    // In the order in which they count.
    let mut fitting = [const { Vec::new() }; 4];
    let running = running.into_iter().map(|session| (Choice::Running(session), 0));
    for (choice, has_ended) in running.chain(ended.into_iter().map(|choice| (choice, 1))) {
        match choice.names().fit(wanted) {
            Some(Fit::Whole) => fitting[has_ended].push(choice),
            Some(Fit::Start) => fitting[2 + has_ended].push(choice),
            None => {}
        }
    }
    fitting.into_iter().find_map(only_one).unwrap_or_else(|| {
        Err(Error::Session(format!(
            "there is no session {wanted}. moat ls --all shows those there are"
        )))
    })
}

/// Nothing if there is none, and an error if nobody can say which one is meant.
fn only_one(mut choices: Vec<Choice>) -> Option<Result<Choice>> {
    if choices.len() < 2 {
        return choices.pop().map(Ok);
    }
    let mut names: Vec<_> = choices.iter().map(|choice| choice.names().to_string()).collect();
    names.sort();
    Some(Err(Error::Session(format!(
        "which session? There are {}",
        names.join(", ")
    ))))
}

/// What the user calls the session with this name, as its log says.
fn label_in_log(state: &Path, name: &str) -> Option<Label> {
    let path = state::logs(state).join(name).with_extension("jsonl");
    let line = Reader::new(File::open(path).ok()?).next_line().ok()??;
    match line.content {
        Content::Event(_, Entry::Session { label, .. }) => label?.parse().ok(),
        _ => None,
    }
}
