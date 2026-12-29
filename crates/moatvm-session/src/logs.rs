//! The logs of the sessions, also of those that have ended. `docs/log.md` says what is in them.

use std::collections::BTreeMap;
use std::fs::{self, File, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};

use moatvm_log::{Content, Entry, Line, Reader, Time};

use crate::attach::client::{Choice, choose, files};
use crate::state::label::Label;
use crate::{Error, Result, state};

pub mod text;

/// How often to look whether a session has written more.
const PAUSE: Duration = Duration::from_millis(if cfg!(test) { 10 } else { 250 });

/// What there is of a session besides its log.
const WORDS: &str = "txt";
const LOG: &str = "jsonl";

/// A session that has a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logged {
    pub name: String,
    /// What the user calls it, from the first event as well.
    pub label: Option<Label>,
    /// Whether it still runs.
    pub alive: bool,
    /// How large the log is.
    pub bytes: u64,
    /// From the first event. `None` if there is none: the session has failed before it could begin.
    pub started: Option<Time>,
    /// The same. An older Moat did not write these.
    pub agent: Option<String>,
    pub repository: Option<String>,
}

/// All sessions that have a log. The one that has written something last comes first.
pub fn all(state: &Path) -> Vec<Logged> {
    let mut logs: Vec<_> = files(state, &state::logs(state))
        .into_iter()
        .filter_map(|(file, path)| {
            let name = session_of(&file, LOG)?;
            let metadata = fs::symlink_metadata(&path).ok().filter(Metadata::is_file)?;
            Some((changed(&metadata), logged(state, name, &path, metadata.len())))
        })
        .collect();
    logs.sort_by(|(a, _), (b, _)| b.cmp(a));
    logs.into_iter().map(|(_, log)| log).collect()
}

/// What the user calls the session with this name, as its log says.
pub(crate) fn label(state: &Path, name: &str) -> Option<Label> {
    let path = state::logs(state).join(name).with_extension(LOG);
    logged(state, name, &path, 0).label
}

fn logged(state: &Path, name: &str, path: &Path, bytes: u64) -> Logged {
    let first = File::open(path).and_then(|file| Reader::new(file).next_line());
    let (started, label, agent, repository) = match first {
        Ok(Some(Line {
            content:
                Content::Event(
                    time,
                    Entry::Session {
                        label,
                        agent,
                        repository,
                        ..
                    },
                ),
            ..
        })) => (Some(time), label, agent, repository),
        _ => (None, None, None, None),
    };
    Logged {
        name: name.to_owned(),
        // One that nobody could have given to a session is none.
        label: label.and_then(|label| label.parse().ok()),
        alive: state::is_alive(state, name),
        bytes,
        started,
        agent,
        repository,
    }
}

/// The name of the session that a file in `sessions/` belongs to, if it has this extension.
fn session_of<'a>(file: &'a str, extension: &str) -> Option<&'a str> {
    let (name, its) = file.split_once('.')?;
    (its == extension && state::is_name(name)).then_some(name)
}

fn changed(metadata: &Metadata) -> SystemTime {
    metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH)
}

/// A log that is being read.
pub struct Reading {
    pub name: String,
    state: PathBuf,
    reader: Reader<File>,
    follow: bool,
    /// Whether the session was running before the last look at the file. Only if not, that was all of it.
    alive: bool,
    /// Whether there was nothing new.
    quiet: bool,
}

/// What comes next in a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    Line(Box<Line>),
    /// Nothing at the moment. Asking again waits for a short while.
    Quiet,
    End {
        /// Whether the session is still running.
        alive: bool,
        /// Whether the log ends in the middle of a line.
        cut_off: bool,
    },
}

/// Opens the log of a session, which is found as in [`crate::client::find`]. With `follow` the log ends when the session does.
pub fn open(state: &Path, name: Option<&str>, follow: bool) -> Result<Reading> {
    let name = match choose(state, name, ".jsonl")? {
        Choice::Running(session) => session.name,
        Choice::Ended { name, .. } => name,
    };
    let path = state::logs(state).join(&name).with_extension(LOG);
    let file = File::open(&path).map_err(|e| Error::io(&format!("open {}", path.display()), e))?;
    Ok(Reading {
        alive: state::is_alive(state, &name),
        name,
        state: state.to_owned(),
        reader: Reader::new(file),
        follow,
        quiet: false,
    })
}

impl Reading {
    /// The next line, or what else there is.
    pub fn next_line(&mut self) -> Result<Next> {
        if std::mem::take(&mut self.quiet) {
            thread::sleep(PAUSE);
            self.alive = state::is_alive(&self.state, &self.name);
        }
        let line = self.reader.next_line().map_err(|e| Error::io("read the log", e))?;
        Ok(match line {
            Some(line) => Next::Line(Box::new(line)),
            None if self.follow && self.alive => {
                self.quiet = true;
                Next::Quiet
            }
            None => Next::End {
                alive: self.alive,
                cut_off: self.reader.is_in_a_line(),
            },
        })
    }
}

/// What [`prune`] has removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub sessions: usize,
    pub bytes: u64,
}

/// Removes the logs of sessions that ended longer ago than this, and what those said to the user.
pub fn prune(state: &Path, older_than: Duration) -> Result<Pruned> {
    let dir = state::logs(state);
    if !dir.exists() {
        return Ok(Pruned::default());
    }
    // In a directory of somebody else this fails.
    state::prepare(state)?;
    let failed = |e| Error::io(&format!("remove old logs in {}", dir.display()), e);
    // A session makes its log before anybody can see that it lives.
    let _all = state::lock_all(state).map_err(failed)?;

    let mut sessions = BTreeMap::<_, Vec<_>>::new();
    for entry in fs::read_dir(&dir).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let (file, path) = (entry.file_name(), entry.path());
        let Some(file) = file.to_str() else { continue };
        // The words come first: with the log goes what keeps the name from being used again.
        for (order, extension) in [WORDS, LOG].into_iter().enumerate() {
            if let Some(name) = session_of(file, extension) {
                match fs::symlink_metadata(&path) {
                    Ok(metadata) if metadata.is_file() => {
                        let files = sessions.entry(name.to_owned()).or_default();
                        files.push((order, path.clone(), changed(&metadata), metadata.len()));
                    }
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(failed(e)),
                    _ => {}
                }
            }
        }
    }
    let (now, mut pruned) = (SystemTime::now(), Pruned::default());
    for (name, mut files) in sessions {
        files.sort_by_key(|&(order, ..)| order);
        // That of the log, if there is one. A time in the future is now.
        let last = files.last().map_or(now, |&(_, _, changed, _)| changed);
        if now.duration_since(last).unwrap_or_default() < older_than || state::is_alive(state, &name) {
            continue;
        }
        pruned.sessions += 1;
        for (_, path, _, bytes) in files {
            match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => {
                    return Err(Error::io(&format!("remove {}", path.display()), e));
                }
                _ => pruned.bytes += bytes,
            }
        }
    }
    Ok(pruned)
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::io::Write;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::state::label::Names;
    use crate::state::{SessionDir, prepare};

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    const DROPPED: &str = r#"{"time":"2026-12-26T20:14:09.123Z","event":"dns_dropped","queries":1}"#;

    struct State(PathBuf);

    impl State {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("moat-logs-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            prepare(&dir).expect("prepare");
            Self(dir)
        }

        fn session(&self) -> (SessionDir, File) {
            SessionDir::create(&self.0, None, |_| Ok(false)).expect("create")
        }

        /// A file in `sessions/` that was changed so long ago.
        fn file(&self, name: &str, text: &str, age: Duration) {
            let path = state::logs(&self.0).join(name);
            fs::write(&path, text).expect("write");
            let file = File::options().write(true).open(&path).expect("open");
            file.set_modified(SystemTime::now() - age).expect("set the time");
        }

        fn left(&self) -> Vec<String> {
            let mut names: Vec<_> = files(&self.0, &state::logs(&self.0))
                .into_iter()
                .map(|(name, _)| name)
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for State {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn old_logs_of_sessions_that_have_ended_go() {
        let state = State::new("prune");
        // Not even with a log that did not change for a long time.
        let (alive, log) = state.session();
        log.set_modified(SystemTime::now() - 90 * DAY).expect("set the time");
        drop(alive.words().expect("words"));
        // Killed: its directory is still there, but nobody holds the lock.
        let killed = state.0.join("work/00000a");
        fs::create_dir(&killed).expect("mkdir");
        fs::write(killed.join("lock"), "").expect("write");
        state.file("00000a.jsonl", "12345", 31 * DAY);

        // The time of the log counts, and that of the words only without one.
        state.file("00000b.jsonl", "123", 31 * DAY);
        state.file("00000b.txt", "12", DAY);
        state.file("00000c.jsonl", "1", 29 * DAY);
        state.file("00000c.txt", "1", 90 * DAY);
        state.file("00000d.txt", "1", 31 * DAY);

        // None of these is the log of a session.
        let others = [
            "00000b.bundle",
            // On most Macs this would be the same file as one in small letters.
            "0000AB.jsonl",
            "00000.jsonl",
            "0000000.jsonl",
            "00000g.jsonl",
            "00000b.jsonl.txt",
            "notes",
        ];
        for name in others {
            state.file(name, "", 90 * DAY);
        }
        let outside = state.0.join("outside");
        fs::write(&outside, "").expect("write");
        symlink(&outside, state::logs(&state.0).join("00000e.jsonl")).expect("link");
        fs::create_dir(state::logs(&state.0).join("00000f.jsonl")).expect("mkdir");

        let before = state.left();
        let want = Pruned { sessions: 3, bytes: 11 };
        assert_eq!(prune(&state.0, 30 * DAY).expect("prune"), want);
        let gone = ["00000a.jsonl", "00000b.jsonl", "00000b.txt", "00000d.txt"];
        let mut left = before.clone();
        left.retain(|name| !gone.contains(&name.as_str()));
        assert_eq!(state.left(), left);

        let want = Pruned { sessions: 1, bytes: 2 };
        assert_eq!(prune(&state.0, Duration::ZERO).expect("prune"), want);
        left.retain(|name| !name.starts_with("00000c"));
        assert_eq!(state.left(), left);
        assert!(outside.exists() && alive.log.exists() && alive.log.with_extension("txt").exists());

        // Somebody who sets the clock back does not keep a log for ever.
        drop(alive);
        log.set_modified(SystemTime::now() + DAY).expect("set the time");
        assert_eq!(prune(&state.0, Duration::ZERO).expect("prune").sessions, 1);
    }

    #[test]
    fn nothing_is_removed_where_others_can_write() {
        let state = State::new("others");
        state.file("00000a.jsonl", "", DAY);
        fs::set_permissions(state::logs(&state.0), Permissions::from_mode(0o777)).expect("chmod");
        let error = prune(&state.0, Duration::ZERO).expect_err("others can write there");
        assert!(error.to_string().contains("others can change"), "{error}");
        assert!(state::logs(&state.0).join("00000a.jsonl").exists());
        // Where there never was a session, nothing is made.
        let nowhere = state.0.join("nowhere");
        assert_eq!(prune(&nowhere, Duration::ZERO).expect("prune"), Pruned::default());
        assert!(!nowhere.exists());
    }

    /// While a session starts, it holds this lock.
    #[test]
    fn a_session_that_is_just_starting_is_left_alone() {
        let state = State::new("starting");
        let all = state::lock_all(&state.0).expect("lock");
        state.file("00000a.jsonl", "", DAY);
        let dir = state.0.clone();
        let pruning = thread::spawn(move || prune(&dir, Duration::ZERO));
        thread::sleep(Duration::from_millis(50));
        assert!(!pruning.is_finished());
        let work = state.0.join("work/00000a");
        fs::create_dir(&work).expect("mkdir");
        let lock = File::create(work.join("lock")).expect("create");
        lock.lock().expect("lock");
        drop(all);
        assert_eq!(pruning.join().expect("join").expect("prune"), Pruned::default());
        assert_eq!(state.left(), ["00000a.jsonl"]);
    }

    #[test]
    fn what_a_list_shows() {
        let state = State::new("list");
        let (alive, _log) = state.session();
        let old = r#"{"time":"2026-12-26T20:14:09.123Z","event":"session","name":"00000a","image":"i","base":"b","mode":"deny","presets":[],"rules":0}"#;
        let new = old.replace(r#""rules":0"#, r#""rules":0,"agent":"claude","repository":"/a\u001b""#);
        state.file("00000a.jsonl", &format!("{old}\n{DROPPED}\n"), 2 * DAY);
        state.file("00000b.jsonl", &format!("{new}\n"), DAY);
        // Half an event, and one that is not the first of a session.
        state.file("00000c.jsonl", &new[..40], 3 * DAY);
        state.file("00000d.jsonl", &format!("{DROPPED}\n"), 4 * DAY);
        state.file("00000e.txt", "", DAY);

        let logs = all(&state.0);
        let names: Vec<_> = logs.iter().map(|log| log.name.as_str()).collect();
        assert_eq!(names, [alive.name.as_str(), "00000b", "00000a", "00000c", "00000d"]);
        let shown = |log: &Logged| (log.alive, log.started.clone().map(|time| time.clock().to_owned()));
        assert_eq!(shown(&logs[0]), (true, None));
        assert_eq!(shown(&logs[1]), (false, Some("20:14:09".to_owned())));
        assert_eq!(logs[1].agent.as_deref(), Some("claude"));
        assert_eq!(logs[1].repository.as_deref(), Some("/a\u{1b}"));
        assert_eq!(logs[1].bytes, new.len() as u64 + 1);
        assert_eq!(shown(&logs[2]), (false, Some("20:14:09".to_owned())));
        assert_eq!(logs[2].agent, None);
        assert_eq!(shown(&logs[3]), (false, None));
        assert_eq!(shown(&logs[4]), (false, None));
    }

    #[test]
    fn a_log_is_found_by_the_start_of_a_name() {
        let state = State::new("find");
        for name in ["12ab34.jsonl", "12cd34.jsonl", "56ab34.txt"] {
            state.file(name, "", DAY);
        }
        for name in ["12a", "12ab34", "moat/12ab34"] {
            assert_eq!(open(&state.0, Some(name), false).expect(name).name, "12ab34");
        }
        for (name, want) in [
            (Some("12"), "which session?"),
            (Some("56"), "there is no session 56"),
            (Some(""), "there is no session"),
            (Some("../sessions/12a"), "there is no session"),
            (None, "no session is running"),
        ] {
            let Err(error) = open(&state.0, name, false) else {
                panic!("{name:?} is found");
            };
            assert!(error.to_string().contains(want), "{error}");
        }
    }

    #[test]
    fn a_session_is_found_by_the_name_from_the_user() {
        use std::os::unix::net::UnixListener;

        let state = State::new("label");
        let ended = |name: &str, label: &str| {
            let first = format!(
                r#"{{"time":"2026-12-26T20:14:09.123Z","event":"session","name":"{name}","label":"{label}","image":"i","base":"b","mode":"deny","presets":[],"rules":0}}"#
            );
            state.file(&format!("{name}.jsonl"), &format!("{first}\n"), DAY);
        };
        ended("00000a", "fix-login");
        ended("00000b", "docs");
        ended("00000c", "docs");
        // It starts like the digits of another one.
        ended("00000d", "ab");
        state.file("ab0000.jsonl", "", DAY);
        // Nobody has checked this one.
        ended("00000e", "x\\u001b[2J");
        let run = |label: &str| {
            let label = Some(label.parse().expect("a name"));
            let (dir, log) = SessionDir::create(&state.0, label, |_| Ok(false)).expect("create");
            let listener = state::with_address(&dir.socket, |path| UnixListener::bind(path)).expect("bind");
            (dir, log, listener)
        };
        let (longer, ..) = &run("fix-login-2");
        let (again, ..) = &run("web");
        ended("00000f", "web");
        // Not even if only one runs.
        let alone = State::new("label-alone");
        let (dir, _log) = alone.session();
        let _listener = state::with_address(&dir.socket, |path| UnixListener::bind(path)).expect("bind");
        assert_eq!(open(&alone.0, None, false).expect("the only one").name, dir.name);
        for typed in ["", "moat/"] {
            let error = open(&alone.0, Some(typed), false)
                .map(drop)
                .expect_err(typed)
                .to_string();
            assert!(error.contains("an empty name"), "{error}");
        }

        let find = |typed: &str| open(&state.0, Some(typed), false).map(|log| log.name);
        let both = Names::new(&longer.name, longer.label.as_ref());
        for (typed, want) in [
            // All of a name counts more than the start of one, even if that session has ended.
            ("fix-login", "00000a"),
            ("moat/fix-login-00000a", "00000a"),
            ("00000a", "00000a"),
            ("ab", "00000d"),
            ("ab0000", "ab0000"),
            // Then one that runs counts more.
            ("fix", longer.name.as_str()),
            ("fix-login-", &longer.name),
            (&both.branch(), &longer.name),
            (&longer.name, &longer.name),
            ("web", &again.name),
        ] {
            assert_eq!(find(typed).expect(typed), want, "{typed}");
        }
        for (typed, want) in [
            ("docs", "which session? There are docs (00000b), docs (00000c)"),
            ("do", "which session? There are docs (00000b), docs (00000c)"),
            ("x", "there is no session x"),
            ("login", "there is no session login"),
        ] {
            let error = find(typed).expect_err(typed).to_string();
            assert!(error.contains(want), "{typed}: {error}");
        }
        let labels = |name: &str| {
            let logs = all(&state.0);
            let log = logs.iter().find(|log| log.name == name).expect("a log");
            log.label.as_ref().map(Label::to_string)
        };
        assert_eq!(labels("00000a").as_deref(), Some("fix-login"));
        assert_eq!((labels("00000e"), labels("ab0000")), (None, None));
    }

    #[test]
    fn a_log_is_followed_until_its_session_ends() {
        let state = State::new("follow");
        let (dir, mut log) = state.session();
        let mut reading = Reading {
            name: dir.name.clone(),
            state: state.0.clone(),
            reader: Reader::new(File::open(&dir.log).expect("open")),
            follow: true,
            alive: true,
            quiet: false,
        };
        assert_eq!(reading.next_line().expect("next"), Next::Quiet);
        let (start, rest) = DROPPED.split_at(20);
        log.write_all(start.as_bytes()).expect("write");
        assert_eq!(reading.next_line().expect("next"), Next::Quiet);
        writeln!(log, "{rest}").expect("write");
        assert!(matches!(reading.next_line().expect("next"), Next::Line(line) if line.text == DROPPED));
        assert_eq!(reading.next_line().expect("next"), Next::Quiet);
        // What it writes last is not lost, although it has ended already when somebody looks.
        writeln!(log, "{DROPPED}").expect("write");
        log.write_all(start.as_bytes()).expect("write");
        reading.follow = false;
        assert!(matches!(reading.next_line().expect("next"), Next::Line(_)));
        let end = |alive| Next::End { alive, cut_off: true };
        assert_eq!(reading.next_line().expect("next"), end(true), "without following");
        reading.follow = true;
        assert_eq!(reading.next_line().expect("next"), Next::Quiet);
        drop(dir);
        assert_eq!(reading.next_line().expect("next"), end(false));
    }
}
