//! Shows a session on the user's terminal, until the session ends or the user goes away.

use std::fmt::Write as _;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use moatvm_proto::Exit;
use moatvm_proto::frame::{self, Kind};
use moatvm_proxy::{Answer, Question};
use rustix::event::{PollFd, PollFlags, poll};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;

use crate::attach::outbox::Outbox;
use crate::attach::wire::{self, Control, Event};
use crate::state::label::{Label, Names};
use crate::terminal::fence::{Fence, Place, Reply};
use crate::terminal::filter::Filter;
use crate::terminal::keys::{BACK, Key, Keys, MenuKeys, Pressed};
use crate::terminal::menu::{self, Menu};
use crate::terminal::tell::{Style, Teller, plain};
use crate::terminal::{self, INPUT_PAUSE, RawMode, streams::Sink};
use crate::{Error, Result};

/// How long a question has to be on the screen before a key is an answer to it. What was typed before was not meant for
/// it.
pub(crate) const READING: Duration = Duration::from_millis(500);
/// When a terminal that has not said that it shows a question is asked again, at the next yes.
const LOST: Duration = Duration::from_secs(5);

/// How the view of a session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Viewed {
    /// The session is over, with this exit code.
    Ended(u8),
    /// The user has left, by a key or by a signal with this number, and the session goes on.
    Left(Option<u8>),
}

impl Viewed {
    /// The exit code for a command that has shown a session.
    pub fn code(self) -> u8 {
        match self {
            Self::Ended(code) => code,
            Self::Left(signal) => signal.map_or(0, |signal| 128 + signal),
        }
    }
}

/// Whether the user sees the agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shown {
    /// With this key for the menu.
    Yes(Key),
    /// They leave as soon as it runs.
    Detached,
}

struct View {
    outbox: Arc<Outbox>,
    display: Mutex<Display>,
    /// Set by whoever closes the connection on this side.
    left: Mutex<Option<Viewed>>,
    /// The agent does not have the terminal any more.
    done: AtomicBool,
    key: Key,
    detached: bool,
}

/// The answers so far: the session may not have taken note of the last one when it sends the next list.
#[derive(Default)]
pub(crate) struct Answered(Vec<(Question, Answer)>);

impl Answered {
    pub fn add(&mut self, question: Question, answer: Answer) {
        self.0.push((question, answer));
    }

    /// Leaves out the questions that have an answer.
    pub fn still_open(&self, open: Vec<Question>) -> Vec<Question> {
        let is_old = |question: &Question| {
            self.0.iter().any(|(before, answer)| match answer {
                Answer::Once => before.id == question.id && before.request == question.request,
                Answer::Never => true,
                _ => before.id == question.id,
            })
        };
        open.into_iter().filter(|question| !is_old(question)).collect()
    }
}

/// The user's terminal.
struct Display {
    sink: Sink<Box<dyn io::Write + Send>>,
    raw: Option<RawMode>,
    session: String,
    /// What the user calls it.
    label: Option<Label>,
    /// The menu is shown instead of the agent.
    menu: bool,
    /// The screen does not show what the agent has drawn, until it comes again as a whole.
    stale: bool,
    /// The open questions, without those that were answered here.
    questions: Vec<Question>,
    answered: Answered,
    /// Whether all of the question is on the screen.
    takes_yes: bool,
    /// The keys that the menu offers, and the one that Enter stands for.
    keys: Vec<u8>,
    selected: u8,
    /// Finds out when the terminal shows what was written to it.
    fence: Fence,
    /// When the terminal was asked whether it shows the first question as it is.
    asked: Option<Instant>,
    /// Since when it does, as it has said itself.
    since: Option<Instant>,
    /// Since when it is the first one, whatever request it shows.
    first_since: Instant,
    /// The last question for which the terminal has rung.
    rung: u64,
}

/// Shows what comes from `stream` until the session is over or the user leaves. Also returns the name of the session if
/// the agent has run and goes on.
pub(crate) fn view(stream: UnixStream, shown: Shown, mut teller: Teller) -> Result<(Viewed, Option<String>)> {
    let (key, detached) = match shown {
        Shown::Yes(key) => (key, false),
        Shown::Detached => (Key::default(), true),
    };
    let failed = |e| Error::io("show the session", e);
    let view = Arc::new(View {
        outbox: Outbox::start(stream, None).map_err(failed)?,
        display: Mutex::new(Display {
            sink: Sink::new(Box::new(io::stdout()), Some(Filter::default())),
            raw: None,
            session: String::new(),
            label: None,
            menu: false,
            stale: false,
            questions: Vec::new(),
            answered: Answered::default(),
            takes_yes: false,
            keys: Vec::new(),
            selected: BACK,
            fence: Fence::default(),
            asked: None,
            since: None,
            first_since: Instant::now(),
            rung: 0,
        }),
        left: Mutex::new(None),
        done: AtomicBool::new(false),
        key,
        detached,
    });
    let _signals = Signals::start(&view)?;
    let mut input = None;
    let result = view.show(&mut input, &mut teller);
    // What it says about a step that has not come to its end comes before everything else.
    drop(teller);
    view.outbox.give_up();
    view.leave(&mut input, true);
    let left = *view.left.lock().unwrap_or_else(PoisonError::into_inner);
    let (name, label) = {
        let display = view.display();
        (display.session.clone(), display.label.clone())
    };
    match (result, left) {
        (Ok(None), Some(left)) => {
            if name.is_empty() {
                return Ok((left, None));
            }
            let handle = Names::new(&name, label.as_ref()).handle();
            plain(&if detached {
                format!("the session runs. Show it with: moat attach {handle}")
            } else {
                format!("the session goes on. Come back with: moat attach {handle}")
            });
            Ok((left, Some(name)))
        }
        (Ok(None), None) => Err(Error::Session(
            "the connection to the session is gone. If it still runs, moat ls shows it".to_owned(),
        )),
        (Ok(Some(viewed)), _) => Ok((viewed, None)),
        (Err(e), _) => Err(e),
    }
}

impl View {
    fn display(&self) -> MutexGuard<'_, Display> {
        self.display.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns `None` if the connection has ended before the session.
    fn show(self: &Arc<Self>, input: &mut Option<JoinHandle<()>>, teller: &mut Teller) -> Result<Option<Viewed>> {
        loop {
            let Ok(Some(frame)) = frame::read(self.outbox.stream()) else {
                return Ok(None);
            };
            let failed = |e: moatvm_proto::Error| Error::Session(format!("the session cannot be understood: {e}"));
            match frame.kind {
                Kind::Data => {
                    if !self.display().show(&frame.payload) {
                        self.close(Viewed::Left(Some(terminal::HANGUP)));
                    }
                    continue;
                }
                Kind::Exit => {
                    let Exit { code, .. } = frame::decode(&frame).map_err(failed)?;
                    return Ok(Some(Viewed::Ended(code)));
                }
                _ => {}
            }
            match frame::decode(&frame).map_err(failed)? {
                Event::Say { text } => teller.say(&text),
                Event::Step { text } => teller.step(&text),
                Event::StepDone => teller.done(),
                Event::Failed { text } => teller.fail(&text),
                Event::Started { session, label } => {
                    teller.hand_over();
                    let mut display = self.display();
                    display.session = session;
                    display.label = label;
                    if self.detached {
                        drop(display);
                        self.close(Viewed::Left(None));
                        return Ok(None);
                    }
                    if input.is_none() {
                        display.raw = Some(RawMode::start()?);
                        let view = Arc::clone(self);
                        *input = Some(thread::spawn(move || view.read_keys()));
                    }
                }
                Event::Redraw => self.display().stale = false,
                Event::Questions { open } => self.display().ask(open, self.key),
                Event::Ended => self.leave(input, false),
                Event::Detached { why } => {
                    self.leave(input, true);
                    teller.say(&why);
                    return Ok(Some(Viewed::Left(None)));
                }
                Event::Error { message } => return Err(Error::Session(message)),
                // Not to a view.
                Event::Info(_) | Event::Dialed => {}
            }
        }
    }

    /// Gives the terminal back to the user. If the agent goes on, its screen stays above.
    fn leave(&self, input: &mut Option<JoinHandle<()>>, goes_on: bool) {
        self.done.store(true, Ordering::Relaxed);
        if let Some(input) = input.take() {
            let _ = input.join();
        }
        self.display().leave(goes_on);
    }

    /// Closes the connection from this side.
    fn close(&self, why: Viewed) {
        let mut left = self.left.lock().unwrap_or_else(PoisonError::into_inner);
        left.get_or_insert(why);
        drop(left);
        self.outbox.give_up();
    }

    fn read_keys(&self) {
        let mut keys = Keys::new(self.key);
        let mut menu = MenuKeys::default();
        let mut buf = [0; 16 << 10];
        while !self.done.load(Ordering::Relaxed) {
            let stdin = io::stdin();
            let mut out = Vec::new();
            // Not a blocking read: it would take the first key the user types after the agent has ended.
            let ready = poll(&mut [PollFd::new(&stdin.as_fd(), PollFlags::IN)], Some(&INPUT_PAUSE));
            let typed = match ready {
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => break,
                Ok(0) => {
                    if keys.waits() {
                        keys.flush(&mut out);
                        self.outbox.push_data(&out);
                    }
                    if let Some(key) = menu.pause()
                        && !self.choose(key)
                    {
                        return;
                    }
                    continue;
                }
                // Not through the standard library, which reads ahead.
                Ok(_) => match rustix::io::read(&stdin, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => &buf[..n],
                    Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => continue,
                    Err(_) => break,
                },
            };
            if self.display().menu {
                if !menu.read(typed).into_iter().all(|pressed| self.choose(pressed)) {
                    return;
                }
                continue;
            }
            let is_ours = |place| self.display().cursor_is_at(place);
            let ours = keys.read(typed, &mut out, is_ours);
            self.outbox.push_data(&out);
            if let Some(end) = ours {
                // No answer yet, but it can be the start of something that is not one either.
                menu = MenuKeys::default();
                menu.read(&typed[end..]);
                self.display().open_menu(self.key);
            }
        }
        if !self.done.load(Ordering::Relaxed) {
            // The terminal is gone.
            self.close(Viewed::Left(Some(terminal::HANGUP)));
        }
    }

    /// Something was typed while the menu is shown. Returns false if the user leaves.
    fn choose(&self, pressed: Pressed) -> bool {
        let mut display = self.display();
        let key = match pressed {
            Pressed::Up | Pressed::Down => {
                display.selected = Menu::next_to(&display.keys, display.selected, pressed == Pressed::Up);
                display.draw_menu(self.key);
                return true;
            }
            Pressed::Cursor(place) => {
                display.cursor_is_at(place);
                return true;
            }
            // Enter is the key that is selected, with all that holds for it.
            Pressed::Key(b'\r') => display.selected,
            Pressed::Key(key) => key,
        };
        if let Some(answer) = display.questions.first().and_then(|first| menu::answer(first, key)) {
            let Some(question) = display.answer(answer, self.key) else {
                return true;
            };
            self.outbox.push(wire::encode(&Control::Answer {
                question: question.id,
                request: question.request,
                answer,
            }));
            display.hint(self.key);
            if display.questions.is_empty() {
                display.close_menu();
                self.outbox.push(wire::encode(&Control::Redraw));
            } else {
                display.draw_menu(self.key);
            }
            return true;
        }
        drop(display);
        match key {
            b'd' | b'D' => {
                self.close(Viewed::Left(None));
                return false;
            }
            b's' | b'S' | BACK | b'q' => {}
            _ if self.key.byte() == Some(key) => self.outbox.push_data(&[key]),
            _ => return true,
        }
        self.display().close_menu();
        self.outbox.push(wire::encode(&Control::Redraw));
        // After that, so that the agent's last words are on the screen.
        if matches!(key, b's' | b'S') {
            self.outbox.push(wire::encode(&Control::Stop));
        }
        true
    }
}

impl Display {
    /// Returns false if the terminal is gone.
    fn show(&mut self, bytes: &[u8]) -> bool {
        self.menu || self.stale || self.sink.write(bytes)
    }

    /// The alternate screen keeps what is on the main one.
    fn open_menu(&mut self, key: Key) {
        self.sink.reset();
        self.menu = true;
        self.shows_another();
        self.sink.write_plain(b"\x1b[?1049h");
        self.draw_menu(key);
    }

    fn draw_menu(&mut self, key: Key) {
        if !self.menu {
            return;
        }
        let names = Names::new(&self.session, self.label.as_ref());
        let size = terminal::size();
        let menu = menu::draw(names, key, &self.questions, self.selected, size);
        if menu.takes_yes && !self.takes_yes {
            // All of the question is there only now.
            self.shows_something_new();
        }
        self.takes_yes = menu.takes_yes;
        if !menu.keys.contains(&self.selected) {
            self.selected = BACK;
        }
        self.keys = menu.keys;
        let text = match std::env::var("NO_COLOR") {
            Ok(set) if !set.is_empty() => menu::without_colors(&menu.text),
            _ => menu.text,
        };
        let mut text = match Style::of_stderr() {
            Some(_) => text,
            None => menu::without_signs(&text),
        };
        if self.takes_yes && self.asked.is_none() && !self.questions.is_empty() {
            self.asked = Some(Instant::now());
            self.fence.ask(size, &mut text);
            let _ = write!(text, "\x1b[{};1H", menu.end);
        }
        self.sink.write_plain(format!("\x1b[2J{text}").as_bytes());
    }

    fn shows_another(&mut self) {
        self.shows_something_new();
        self.first_since = Instant::now();
        self.selected = BACK;
    }

    /// The next time the menu is drawn, the user has to read it before a yes.
    fn shows_something_new(&mut self) {
        self.asked = None;
        self.since = None;
    }

    /// The terminal has another size. Where it has put the cursor meanwhile says nothing.
    fn resized(&mut self, key: Key) {
        if self.since.is_none() {
            self.asked = None;
        }
        self.draw_menu(key);
    }

    /// The terminal has said where the cursor is. Returns whether Moat has asked.
    fn cursor_is_at(&mut self, place: Place) -> bool {
        let reply = self.fence.reply(place);
        if reply == Reply::Arrived && self.menu {
            self.since = Some(Instant::now());
        }
        reply != Reply::Agents
    }

    /// The session has other questions now.
    fn ask(&mut self, open: Vec<Question>, key: Key) {
        let open = self.answered.still_open(open);
        if open == self.questions {
            return;
        }
        let first_changed = open.first() != self.questions.first();
        let is_another = open.first().map(|question| question.id) != self.questions.first().map(|question| question.id);
        self.questions = open;
        self.hint(key);
        if self.menu {
            if is_another {
                self.shows_another();
            } else if first_changed {
                self.shows_something_new();
                // A yes was for the request before. A no holds whatever is shown, so it stays.
                let answer = self
                    .questions
                    .first()
                    .and_then(|first| menu::answer(first, self.selected));
                if answer.is_some_and(Answer::is_yes) {
                    self.selected = BACK;
                }
            }
            self.draw_menu(key);
        }
    }

    /// Shows in the title whether there is a question, and rings once for each.
    fn hint(&mut self, key: Key) {
        if self.questions.is_empty() {
            return self.sink.set_title(None);
        }
        self.sink.set_title(Some(&menu::title(key)));
        let last = self.questions.iter().map(|question| question.id).max().unwrap_or(0);
        if last > self.rung {
            self.rung = last;
            self.sink.write_plain(b"\x07");
        }
    }

    /// Takes the first question off the list. `None` if the user cannot have read it yet.
    fn answer(&mut self, answer: Answer, key: Key) -> Option<Question> {
        // A no is about the destination and not the request. An agent that shows another request all the time must not be
        // able to prevent it, and neither must a terminal that does not say what it shows.
        let since = if answer.is_yes() {
            self.since.filter(|_| self.takes_yes)
        } else {
            Some(self.first_since)
        };
        if since.is_none() && self.takes_yes {
            self.is_too_soon(key);
        }
        if since.is_none_or(|since| since.elapsed() < READING) {
            return None;
        }
        let question = self.questions.remove(0);
        if answer == Answer::Never {
            self.questions.clear();
        }
        self.answered.add(question.clone(), answer);
        self.shows_another();
        Some(question)
    }

    /// Tells the user why a yes does nothing.
    fn is_too_soon(&mut self, key: Key) {
        // The answer can have got lost.
        if self.asked.is_some_and(|asked| asked.elapsed() > LOST) {
            self.asked = None;
            self.draw_menu(key);
        }
        let cols = usize::from(terminal::size().cols);
        let words: String = format!("  {}", menu::TOO_SOON)
            .chars()
            .take(cols.saturating_sub(1))
            .collect();
        self.sink.write_plain(format!("\r{words}\r").as_bytes());
    }

    fn close_menu(&mut self) {
        if std::mem::take(&mut self.menu) {
            self.sink.write_plain(b"\x1b[?1049l");
            self.stale = true;
        }
    }

    fn leave(&mut self, goes_on: bool) {
        self.close_menu();
        self.sink.set_title(None);
        let Some(raw) = self.raw.take() else { return };
        let alternate = self.sink.alternate();
        self.sink.reset();
        if goes_on && !alternate {
            // Below what the agent has drawn. After the alternate screen the cursor is where it was before.
            self.sink.write_plain(b"\x1b[999;1H\r\n");
        }
        drop(raw);
    }
}

/// Passes on what signals mean for a view.
struct Signals {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Signals {
    fn start(view: &Arc<View>) -> Result<Self> {
        let failed = |e| Error::io("receive signals", e);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .map_err(failed)?;
        let context = runtime.enter();
        let mut resize = signal(SignalKind::window_change()).map_err(failed)?;
        let mut hangup = signal(SignalKind::hangup()).map_err(failed)?;
        let mut interrupt = signal(SignalKind::interrupt()).map_err(failed)?;
        let mut terminate = signal(SignalKind::terminate()).map_err(failed)?;
        drop(context);
        let (stop, mut stopped) = oneshot::channel();
        let view = Arc::clone(view);
        let thread = thread::spawn(move || {
            runtime.block_on(async {
                loop {
                    let number = tokio::select! {
                        _ = &mut stopped => return,
                        _ = resize.recv() => {
                            view.outbox.push(wire::encode(&Control::Resize { size: terminal::size() }));
                            view.display().resized(view.key);
                            continue;
                        }
                        _ = hangup.recv() => terminal::HANGUP,
                        _ = interrupt.recv() => 2,
                        _ = terminate.recv() => 15,
                    };
                    view.close(Viewed::Left(Some(number)));
                }
            });
        });
        Ok(Self {
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use moatvm_proxy::About;

    use super::*;

    fn question(request: u64) -> Question {
        Question {
            id: 1,
            request: Some(request),
            method: "GET".to_owned(),
            url: "https://docs.rs/serde/".to_owned(),
            hidden: 0,
            length: None,
            about: About::Destination {
                host: "docs.rs".to_owned(),
                encrypted: true,
                sends: false,
                rule: None,
            },
        }
    }

    /// The agent changes its request while the user has a yes selected, and waits until an answer counts again.
    #[test]
    fn a_selected_answer_is_not_for_another_request() {
        for (key, stays) in [(b'y', false), (b'o', false), (b'p', false), (b'n', true), (b'x', true)] {
            let long_ago = Instant::now().checked_sub(READING * 2).expect("a time");
            let mut display = Display {
                sink: Sink::new(Box::new(io::sink()), None),
                raw: None,
                session: "3f9a2c".to_owned(),
                label: None,
                menu: true,
                stale: false,
                questions: vec![question(1)],
                answered: Answered::default(),
                takes_yes: true,
                keys: Vec::new(),
                selected: key,
                fence: Fence::default(),
                asked: Some(long_ago),
                since: Some(long_ago),
                first_since: long_ago,
                rung: 0,
            };
            display.ask(vec![question(1)], Key::default());
            assert_eq!(display.selected, key, "nothing has changed");
            display.ask(vec![question(2)], Key::default());
            assert_eq!(display.selected, if stays { key } else { BACK }, "{}", key as char);
            assert!(display.answer(Answer::Once, Key::default()).is_none(), "too soon");
        }
    }
}
