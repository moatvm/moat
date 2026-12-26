//! Questions to the user: requests that wait until somebody says whether they may go. See `docs/ask.md`.
//!
//! The guest decides what is asked and when, so there is one question for each destination, a limit for how many are open
//! and how long a request waits, and an answer holds only for what was shown.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use hyper::{Method, Uri};
use moatvm_log::{Answer as Logged, Asked, Event, Log};
use moatvm_policy::{HostName, Rule, Source};
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout_at};

use crate::limit::Budget;

/// How long requests wait for an answer, from when the question came up. Most clients wait a little longer, so they get
/// told why.
pub const PATIENCE: Duration = Duration::from_secs(90);
/// Questions at a time. No person answers more.
const MAX_OPEN: usize = 16;
/// Requests that wait, for all questions together.
const MAX_WAITING: usize = 128;
/// How much of a method and of a URL is shown, besides the host.
const MAX_METHOD: usize = 20;
const MAX_TARGET: usize = 300;

/// A question for the user. All text in it is printable ASCII.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    pub id: u64,
    /// The request that is shown. `None` if none waits any more: then an answer holds only for later ones.
    pub request: Option<u64>,
    pub method: String,
    pub url: String,
    /// How many characters of the URL come after that.
    pub hidden: usize,
    /// The length of its body. `None` if it does not say.
    pub length: Option<u64>,
    pub about: About,
}

/// What a question is about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum About {
    /// Whether the agent may go somewhere.
    Destination {
        host: String,
        encrypted: bool,
        /// Whether it wants to do more than read.
        sends: bool,
        /// The number of the rule that wants the user to be asked. Without one, nothing in the policy is about it.
        rule: Option<usize>,
    },
    /// Whether it may send more.
    Upload {
        /// What has allowed it to send at all: a preset, a rule or a host.
        by: String,
        /// How many bytes it has sent.
        sent: u64,
        /// How many more a yes allows, besides the request that is shown.
        more: u64,
    },
}

/// What the user says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// Yes, but only the request that is shown.
    Once,
    Session,
    /// As [`Answer::Session`], and the policy gets a rule for it.
    Policy,
    Deny,
    /// No, also to everything that would be asked from now on.
    Never,
}

impl Answer {
    pub fn is_yes(self) -> bool {
        match self {
            Self::Once | Self::Session | Self::Policy => true,
            Self::Deny | Self::Never => false,
        }
    }
}

/// Where a request wants to go.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Destination {
    /// The rule or the mode because of which the user is asked.
    pub by: Source,
    pub host: HostName,
    pub encrypted: bool,
}

/// What a request is about, for [`Questions::ask`].
#[derive(Clone, Debug)]
pub(crate) enum Subject {
    Destination { to: Destination, sends: bool },
    Upload(Arc<Budget>),
}

impl PartialEq for Subject {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Destination { to, sends }, Self::Destination { to: other, sends: also }) => {
                to == other && sends == also
            }
            (Self::Upload(budget), Self::Upload(other)) => Arc::ptr_eq(budget, other),
            _ => false,
        }
    }
}

/// What is shown of a request.
#[derive(Clone, Debug)]
pub(crate) struct Shown {
    id: u64,
    method: String,
    url: String,
    hidden: usize,
    length: Option<u64>,
    /// What it counts for an upload limit.
    size: u64,
}

impl Shown {
    pub fn new(id: u64, method: &Method, scheme: &str, host: &HostName, uri: &Uri, length: Option<u64>) -> Self {
        let mut method = method.as_str().to_owned();
        if method.len() > MAX_METHOD {
            method.truncate(MAX_METHOD); // a method is ASCII
            method.push_str("...");
        }
        let mut url = format!("{scheme}://{host}");
        let target = uri.path_and_query().map_or("/", |target| target.as_str());
        for byte in target.bytes().take(MAX_TARGET) {
            match byte {
                b'!'..=b'~' => url.push(byte.into()),
                _ => {
                    let _ = write!(url, "%{byte:02X}");
                }
            }
        }
        Self {
            id,
            method,
            url,
            hidden: target.len().saturating_sub(MAX_TARGET),
            length,
            size: 0,
        }
    }

    pub fn with_size(self, size: u64) -> Self {
        Self { size, ..self }
    }
}

/// What becomes of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The user allows it. For the log: how.
    Allowed(&'static str),
    /// There is room for more. Whether it is enough for this request has to be seen.
    Extended,
    /// There is room for more, and this request, which the user has seen, already counts.
    Counted,
    /// For the guest: why not.
    Denied(String),
}

const FOR_SESSION: &str = "the user, for this session";
const FOR_REQUEST: &str = "the user, for this request";

impl Verdict {
    fn denied(why: &str) -> Self {
        Self::Denied(why.to_owned())
    }

    fn by_user() -> Self {
        Self::denied("the user does not allow it in this session")
    }

    fn unanswered() -> Self {
        Self::denied(
            "the user was asked whether to allow this and has not answered yet. It works as soon as they allow it, so \
             try again later",
        )
    }
}

/// What the user has said about a destination.
#[derive(Clone, Copy, Default)]
struct Settled {
    read: Option<bool>,
    send: Option<bool>,
}

struct Entry {
    id: u64,
    subject: Subject,
    until: Instant,
    /// The request that came last if none waits.
    last: Shown,
    waiting: Vec<Waiting>,
}

struct Waiting {
    shown: Shown,
    tell: oneshot::Sender<Verdict>,
}

#[derive(Default)]
struct Inner {
    /// How many questions there were.
    asked: u64,
    open: Vec<Entry>,
    settled: HashMap<Destination, Settled>,
    /// The user wants no more questions.
    closed: bool,
}

/// The questions of a session.
pub struct Questions {
    log: Arc<Log>,
    inner: Mutex<Inner>,
    changed: watch::Sender<()>,
    patience: Duration,
}

impl Questions {
    pub fn new(log: Arc<Log>) -> Self {
        Self::with_patience(log, PATIENCE)
    }

    pub(crate) fn with_patience(log: Arc<Log>, patience: Duration) -> Self {
        Self {
            log,
            inner: Mutex::default(),
            changed: watch::Sender::new(()),
            patience,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells when [`Questions::open`] may have changed.
    pub fn changes(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// The questions that have no answer yet, the oldest first.
    pub fn open(&self) -> Vec<Question> {
        self.lock().open.iter().map(Entry::question).collect()
    }

    /// Waits until the user has decided about a request.
    pub(crate) async fn ask(&self, subject: Subject, shown: Shown) -> Verdict {
        let request = shown.id;
        let (waiter, until, answer) = {
            let mut inner = self.lock();
            if let Some(verdict) = inner.settled(&subject) {
                return verdict;
            }
            let waiting: usize = inner.open.iter().map(|entry| entry.waiting.len()).sum();
            if waiting >= MAX_WAITING {
                return Verdict::denied("too many requests wait for an answer of the user");
            }
            let at = match inner.open.iter().position(|entry| entry.subject == subject) {
                Some(at) => at,
                None if inner.open.len() >= MAX_OPEN => {
                    return Verdict::denied("the user has too many open questions");
                }
                None => {
                    let id = inner.asked + 1;
                    if self.log.record(&asked(id, &subject)).is_err() {
                        return Verdict::denied("the session log cannot be written");
                    }
                    inner.asked = id;
                    inner.open.push(Entry {
                        id,
                        subject,
                        until: Instant::now() + self.patience,
                        last: shown.clone(),
                        waiting: Vec::new(),
                    });
                    inner.open.len() - 1
                }
            };
            let entry = &mut inner.open[at];
            if entry.waiting.is_empty() {
                entry.last = shown.clone();
            }
            if entry.until <= Instant::now() {
                return Verdict::unanswered();
            }
            let (tell, answer) = oneshot::channel();
            entry.waiting.push(Waiting { shown, tell });
            let waiter = Waiter {
                questions: self,
                question: entry.id,
                request,
            };
            (waiter, entry.until, answer)
        };
        self.changed.send_replace(());
        let answered = timeout_at(until, answer).await;
        drop(waiter);
        match answered {
            Ok(Ok(verdict)) => verdict,
            Ok(Err(_)) | Err(_) => Verdict::unanswered(),
        }
    }

    /// Takes an answer to the question with the number `id`, as it was shown with `request`. Does nothing if this answer
    /// makes no sense for it, or not any more. Returns the rule the policy shall get.
    pub fn answer(&self, id: u64, request: Option<u64>, answer: Answer) -> Option<Rule> {
        let mut inner = self.lock();
        let at = inner.open.iter().position(|entry| entry.id == id)?;
        let entry = &mut inner.open[at];
        let once = entry
            .waiting
            .iter()
            .position(|waiting| Some(waiting.shown.id) == request);
        let makes_sense = match (&entry.subject, answer) {
            (_, Answer::Deny | Answer::Never | Answer::Session) => true,
            (Subject::Destination { .. }, Answer::Once) => once.is_some(),
            (Subject::Destination { to, .. }, Answer::Policy) => to.by == Source::Mode && to.encrypted,
            (Subject::Upload(_), Answer::Once | Answer::Policy) => false,
        };
        let logged = makes_sense
            && self
                .log
                .record(&Event::Answer {
                    id,
                    answer: answer.into(),
                })
                .is_ok();
        // A no holds in any case.
        if !logged && !(makes_sense && matches!(answer, Answer::Deny | Answer::Never)) {
            return None;
        }
        let mut rule = None;
        match (answer, entry.subject.clone()) {
            (Answer::Once, _) => {
                if let Some(once) = once {
                    let waiting = entry.waiting.remove(once);
                    entry.last = waiting.shown;
                    // It fails if the request has just gone away.
                    let _ = waiting.tell.send(Verdict::Allowed(FOR_REQUEST));
                }
                if entry.waiting.is_empty() {
                    inner.open.remove(at);
                }
            }
            (Answer::Never, _) => {
                inner.closed = true;
                inner.settle();
            }
            (yes, Subject::Destination { to, sends }) => {
                let yes = yes != Answer::Deny;
                if answer == Answer::Policy {
                    rule = Some(Rule::allowing(&to.host, !sends));
                }
                let settled = inner.settled.entry(to).or_default();
                // Who may send may read, and who may not read may not send.
                if yes || !sends {
                    settled.read = Some(yes);
                }
                if !yes || sends {
                    settled.send = Some(yes);
                }
                inner.settle();
            }
            (yes, Subject::Upload(budget)) => {
                let mut entry = inner.open.remove(at);
                if yes == Answer::Deny {
                    budget.close();
                } else {
                    // The request that was shown counts here, or the others that wait could take its room.
                    let shown = once.map(|once| entry.waiting.remove(once));
                    budget.extend(shown.as_ref().map_or(0, |waiting| waiting.shown.size));
                    if let Some(waiting) = shown {
                        let _ = waiting.tell.send(Verdict::Counted);
                    }
                }
                for waiting in entry.waiting {
                    let _ = waiting.tell.send(match yes {
                        Answer::Deny => Verdict::by_user(),
                        _ => Verdict::Extended,
                    });
                }
            }
        }
        drop(inner);
        self.changed.send_replace(());
        rule
    }

    /// A request has its answer or does not wait any more.
    fn leave(&self, question: u64, request: u64) {
        let mut inner = self.lock();
        let Some(entry) = inner.open.iter_mut().find(|entry| entry.id == question) else {
            return;
        };
        let Some(at) = entry.waiting.iter().position(|waiting| waiting.shown.id == request) else {
            return;
        };
        entry.last = entry.waiting.remove(at).shown;
        drop(inner);
        self.changed.send_replace(());
    }
}

/// Takes its request out of the list, also when the guest hangs up and nobody waits for the answer any more.
struct Waiter<'a> {
    questions: &'a Questions,
    question: u64,
    request: u64,
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.questions.leave(self.question, self.request);
    }
}

impl Inner {
    /// What becomes of a request without a question, if that is clear.
    fn settled(&self, subject: &Subject) -> Option<Verdict> {
        let settled = match subject {
            Subject::Destination { to, sends } => {
                let settled = self.settled.get(to).copied().unwrap_or_default();
                if *sends { settled.send } else { settled.read }
            }
            Subject::Upload(budget) => budget.is_final().then_some(false),
        };
        match settled {
            Some(true) => Some(Verdict::Allowed(FOR_SESSION)),
            Some(false) => Some(Verdict::by_user()),
            None if self.closed => Some(Verdict::denied(
                "the policy does not allow it, and the user does not want to be asked in this session",
            )),
            None => None,
        }
    }

    /// Ends all questions that have an answer now.
    fn settle(&mut self) {
        let open = std::mem::take(&mut self.open);
        for entry in open {
            match self.settled(&entry.subject) {
                None => self.open.push(entry),
                Some(verdict) => {
                    for waiting in entry.waiting {
                        let _ = waiting.tell.send(verdict.clone());
                    }
                }
            }
        }
    }
}

impl Entry {
    fn question(&self) -> Question {
        let waiting = self.waiting.first();
        let Shown {
            method,
            url,
            hidden,
            length,
            ..
        } = waiting.map_or(&self.last, |waiting| &waiting.shown).clone();
        Question {
            id: self.id,
            request: waiting.map(|waiting| waiting.shown.id),
            method,
            url,
            hidden,
            length,
            about: match &self.subject {
                Subject::Destination { to, sends } => About::Destination {
                    host: to.host.to_string(),
                    encrypted: to.encrypted,
                    sends: *sends,
                    rule: match to.by {
                        Source::Rule(index) => Some(index + 1),
                        Source::Preset(_) | Source::Mode => None,
                    },
                },
                Subject::Upload(budget) => About::Upload {
                    by: budget.by.to_string(),
                    sent: budget.used(),
                    more: budget.portion(),
                },
            },
        }
    }
}

fn asked(id: u64, subject: &Subject) -> Event<'_> {
    let (asks, host) = match subject {
        Subject::Destination { to, sends } => (if *sends { Asked::Send } else { Asked::Read }, Some(to.host.as_str())),
        Subject::Upload(_) => (Asked::Upload, None),
    };
    Event::Question { id, asks, host }
}

impl From<Answer> for Logged {
    fn from(answer: Answer) -> Self {
        match answer {
            Answer::Once => Self::Once,
            Answer::Session => Self::Session,
            Answer::Policy => Self::Policy,
            Answer::Deny => Self::Deny,
            Answer::Never => Self::Never,
        }
    }
}
