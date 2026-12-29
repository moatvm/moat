//! A session on something that is not a terminal, such as a page in a browser. What the agent writes ends here, in the
//! same emulator as in the session process, and what comes out is a [`Picture`]: text in cells. So whoever draws it has
//! to understand no control sequences. See `docs/web.md`.
//!
//! For the session this is a view as any other, and there is only one at a time.

use std::collections::VecDeque;
use std::io;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use moatvm_proto::frame::{self, Frame, Kind};
use moatvm_proto::{Exit, WinSize};
use moatvm_proxy::Answer;
use moatvm_proxy::Question;
use tokio::sync::Notify;

use crate::attach::outbox::Outbox;
use crate::attach::view::{Answered, READING};
use crate::attach::wire::{self, Control, Event};
use crate::terminal::screen::{Screen, clamp};

pub use crate::terminal::menu::{Choice, Words};
pub use crate::terminal::screen::{Cursor, Picture, Run};
pub use crate::terminal::typing::{Action, Modifiers, Mouse, Pressed, Typed};

/// How many of the lines that the session says are kept until somebody looks.
const MAX_WORDS: usize = 200;
/// How long to wait before the session is asked again to draw everything.
const REDRAW: Duration = Duration::from_secs(1);

/// A view of a session. Dropping it is leaving the session, which goes on.
pub struct Remote(Arc<Shared>);

struct Shared {
    outbox: Arc<Outbox>,
    inner: Mutex<Inner>,
    changed: Notify,
}

struct Inner {
    screen: Screen,
    /// How far the user has gone back in what was there before, in lines.
    below: usize,
    /// When the session was last asked to draw everything.
    redrawn: Option<Instant>,
    words: VecDeque<String>,
    questions: Vec<Question>,
    answered: Answered,
    /// Since when the first question is known to whoever looks.
    shown: Option<Shown>,
    has_terminal: bool,
    end: Option<End>,
    /// Whether the user looks at the terminal, and whether the program knows, if it wants to.
    focus: Option<bool>,
    focus_is_told: bool,
}

struct Shown {
    question: Question,
    /// Since when it is the first one, whatever request it shows.
    first: Instant,
    /// Since when it is as it is.
    since: Instant,
}

/// How a session is at the moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Look {
    pub picture: Picture,
    /// The first question, and how many are open.
    pub question: Option<(Words, usize)>,
    /// What the session has said since the last look.
    pub words: Vec<String>,
    /// Whether the agent still has the terminal. If not, the rest is about its work.
    pub has_terminal: bool,
    /// After this nothing changes any more.
    pub end: Option<End>,
}

/// Why a view has ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// The session is over, with this exit code.
    Over(u8),
    /// The session goes on without this view: it is shown somewhere else now.
    Displaced(String),
    /// The connection is gone, and nobody knows more.
    Lost,
}

impl Remote {
    /// `first` was read from `stream` already.
    pub(crate) fn start(stream: UnixStream, size: WinSize, first: Frame) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            outbox: Outbox::start(stream, None)?,
            inner: Mutex::new(Inner {
                screen: Screen::new(size),
                below: 0,
                redrawn: None,
                words: VecDeque::new(),
                questions: Vec::new(),
                answered: Answered::default(),
                shown: None,
                has_terminal: true,
                end: None,
                focus: None,
                focus_is_told: false,
            }),
            changed: Notify::new(),
        });
        let reader = Arc::clone(&shared);
        thread::spawn(move || reader.read(first));
        Ok(Self(shared))
    }

    /// Waits until there is something new to look at. Only one can wait at a time.
    pub async fn changed(&self) {
        self.0.changed.notified().await;
    }

    pub fn look(&self) -> Look {
        let mut inner = self.0.lock();
        let inner = &mut *inner;
        let picture = inner.screen.picture(inner.below);
        inner.below = picture.below;
        inner.show_question();
        let question = inner.questions.first().map(Words::new);
        Look {
            picture,
            question: question.map(|words| (words, inner.questions.len())),
            words: inner.words.drain(..).collect(),
            has_terminal: inner.has_terminal,
            end: inner.end.clone(),
        }
    }

    /// Passes on what the user does. Returns false if the agent takes nothing at the moment. Then it is lost.
    pub fn type_in(&self, typed: &Typed) -> bool {
        let mut inner = self.0.lock();
        if let Typed::Mouse(Mouse {
            action: Action::Wheel(lines),
            ..
        }) = typed
            && inner.screen.modes().mouse().is_none()
            && !inner.screen.modes().alternate
        {
            inner.below = inner.below.saturating_add_signed(-isize::from(*lines));
            self.0.changed.notify_one();
            return true;
        }
        if let Typed::Focus(on) = typed {
            inner.focus = Some(*on);
            inner.focus_is_told = false;
            self.0.tell_focus(&mut inner);
            return true;
        }
        let bytes = crate::terminal::typing::encode(typed, inner.screen.modes(), inner.screen.size());
        if bytes.is_empty() || !inner.has_terminal {
            return true;
        }
        if !self.0.outbox.has_space() {
            return false;
        }
        if !matches!(typed, Typed::Mouse(_)) && std::mem::take(&mut inner.below) > 0 {
            self.0.changed.notify_one();
        }
        self.0.outbox.push_data(&bytes);
        true
    }

    /// The place where the session is shown has another size now.
    pub fn resize(&self, size: WinSize) {
        let size = clamp(size);
        let mut inner = self.0.lock();
        if inner.screen.size() != size {
            inner.screen.resize(size);
            self.0.outbox.push(wire::encode(&Control::Resize { size }));
            self.0.changed.notify_one();
        }
    }

    /// What the user says to the first question, when it was shown with this request. Returns false if it does not count:
    /// there is another question now, there is no such answer to it, or the user cannot have read it yet. A yes that
    /// changes the policy never counts, because that writes a file on this machine.
    pub fn answer(&self, question: u64, request: Option<u64>, key: char) -> bool {
        let mut inner = self.0.lock();
        let Some(shown) = inner.shown.as_ref().filter(|shown| shown.question.id == question) else {
            return false;
        };
        let answer = u8::try_from(key)
            .ok()
            .and_then(|key| crate::terminal::menu::answer(&shown.question, key));
        let Some(answer) = answer.filter(|&answer| answer != Answer::Policy) else {
            return false;
        };
        // As in the menu: an agent that shows another request all the time must not be able to prevent a no.
        let since = if answer.is_yes() { shown.since } else { shown.first };
        if since.elapsed() < READING || answer.is_yes() && shown.question.request != request {
            return false;
        }
        let shown = shown.question.clone();
        self.0.outbox.push(wire::encode(&Control::Answer {
            question,
            request: shown.request,
            answer,
        }));
        inner.answered.add(shown, answer);
        inner.shown = None;
        let open = std::mem::take(&mut inner.questions);
        inner.questions = inner.answered.still_open(open);
        self.0.changed.notify_one();
        true
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.0.outbox.give_up();
    }
}

impl Inner {
    /// Somebody looks now, so the time to read the first question begins, if it is another one.
    fn show_question(&mut self) {
        let now = Instant::now();
        self.shown = self.questions.first().map(|question| match self.shown.take() {
            Some(shown) if shown.question == *question => shown,
            before => Shown {
                question: question.clone(),
                first: before
                    .filter(|before| before.question.id == question.id)
                    .map_or(now, |before| before.first),
                since: now,
            },
        });
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The thread: takes what the session sends as fast as it comes. However much that is, there is only one screen.
    fn read(&self, first: Frame) {
        let mut next = Some(first);
        while let Some(frame) = next {
            let end = self.take(&frame);
            if let Some(end) = end {
                self.lock().end = Some(end);
                break;
            }
            self.changed.notify_one();
            next = frame::read(self.outbox.stream()).ok().flatten();
        }
        self.lock().end.get_or_insert(End::Lost);
        self.outbox.give_up();
        self.changed.notify_one();
    }

    fn take(&self, frame: &Frame) -> Option<End> {
        match frame.kind {
            Kind::Data => {
                self.output(&frame.payload);
                return None;
            }
            Kind::Exit => return Some(frame::decode::<Exit>(frame).map_or(End::Lost, |exit| End::Over(exit.code))),
            _ => {}
        }
        let Ok(event) = frame::decode(frame) else {
            return Some(End::Lost);
        };
        let mut inner = self.lock();
        match event {
            Event::Say { text } | Event::Step { text } | Event::Failed { text } => inner.say(&text),
            Event::Redraw => {
                let size = inner.screen.size();
                inner.screen = Screen::new(size);
            }
            Event::Questions { open } => inner.questions = inner.answered.still_open(open),
            Event::Ended => {
                inner.has_terminal = false;
                inner.questions.clear();
            }
            Event::Detached { why } => return Some(End::Displaced(why)),
            Event::Error { message } => inner.say(&message),
            Event::Started { .. } | Event::StepDone | Event::Info(_) | Event::Dialed => {}
        }
        None
    }

    /// Tells the program whether the user looks at it, if it wants to know. It may want that only later, and it may have
    /// heard something else from the terminal that the session was on before.
    fn tell_focus(&self, inner: &mut Inner) {
        let Some(on) = inner.focus else { return };
        let bytes = crate::terminal::typing::encode(&Typed::Focus(on), inner.screen.modes(), inner.screen.size());
        if bytes.is_empty() {
            inner.focus_is_told = false;
        } else if !inner.focus_is_told && inner.has_terminal && self.outbox.has_space() {
            inner.focus_is_told = true;
            self.outbox.push_data(&bytes);
        }
    }

    fn output(&self, bytes: &[u8]) {
        let mut inner = self.lock();
        // It has been through the filter of the session. This one is for the modes, and in case that one was another.
        let followed = inner.screen.push(bytes, &mut Vec::new());
        let answers = inner.screen.answers();
        if !answers.is_empty() && self.outbox.has_space() {
            self.outbox.push_data(&answers);
        }
        self.tell_focus(&mut inner);
        if !followed && inner.redrawn.is_none_or(|at| at.elapsed() > REDRAW) {
            inner.redrawn = Some(Instant::now());
            self.outbox.push(wire::encode(&Control::Redraw));
        }
    }
}

impl Inner {
    fn say(&mut self, text: &str) {
        self.words.extend(text.lines().map(str::to_owned));
        let too_many = self.words.len().saturating_sub(MAX_WORDS);
        self.words.drain(..too_many);
    }
}
