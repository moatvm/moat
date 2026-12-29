//! What Moat's menu says, and what the keys in it mean. The agent never sees it.

use std::fmt::Write;

use moatvm_policy::Size;
use moatvm_proto::WinSize;
use moatvm_proxy::{About, Answer, Question};
use serde::Serialize;

use unicode_width::UnicodeWidthStr;

use crate::state::label::Names;
use crate::terminal::keys::Key;

/// What a key means as an answer to `question`, if it means anything.
pub(crate) fn answer(question: &Question, key: u8) -> Option<Answer> {
    let (is_destination, can_be_a_rule) = match question.about {
        // Not if a rule asks, because it is there already, and not without encryption, because the rule would hold with it
        // as well.
        About::Destination { encrypted, rule, .. } => (true, encrypted && rule.is_none()),
        About::Upload { .. } => (false, false),
    };
    match key.to_ascii_lowercase() {
        b'y' => Some(Answer::Session),
        b'o' if is_destination && question.request.is_some() => Some(Answer::Once),
        b'p' if can_be_a_rule => Some(Answer::Policy),
        b'n' => Some(Answer::Deny),
        b'x' => Some(Answer::Never),
        _ => None,
    }
}

/// The hint that somebody has to open the menu, for the title of the terminal.
pub(crate) fn title(key: Key) -> String {
    match key.byte() {
        Some(_) => format!("Moat has a question: {key}"),
        None => "Moat has a question: moat attach".to_owned(),
    }
}

/// The menu on the screen.
pub(crate) struct Menu {
    pub text: String,
    /// Whether the user can say yes to the question. Not if the terminal is too small to show all of it.
    pub takes_yes: bool,
    /// The keys that are offered, from top to bottom. The last one only closes the menu.
    pub keys: Vec<u8>,
    /// The row below it, where the cursor is.
    pub end: usize,
}

/// Stands below the menu when a yes comes before the terminal has shown the question.
pub(crate) const TOO_SOON: &str = "The terminal has not shown this yet. Wait a moment, then answer";

/// Goes back to the agent.
pub(crate) const BACK: u8 = 0x1b;

impl Menu {
    /// The key above or below `selected`.
    pub fn next_to(keys: &[u8], selected: u8, up: bool) -> u8 {
        let last = keys.len().saturating_sub(1);
        let at = keys.iter().position(|&key| key == selected).unwrap_or(last);
        let at = if up { at.saturating_sub(1) } else { (at + 1).min(last) };
        keys.get(at).copied().unwrap_or(BACK)
    }
}

/// How much of a question is shown.
#[derive(Clone, Copy)]
struct Room {
    /// Characters of the URL.
    url: usize,
    yes: bool,
}

/// The menu, with the first of the open questions if there are any. Everything the agent has a part in is printable
/// ASCII, see [`Question`].
///
/// The agent chooses how long the URL and the host are, and must not push the question out of the terminal with them. So
/// the URL gets the room that everything else leaves, and if that is not enough for its host and a bit of its path, there
/// is no yes.
///
/// `selected` is the key that Enter stands for. If it is not offered, that is [`BACK`].
pub(crate) fn draw(session: Names<'_>, key: Key, questions: &[Question], selected: u8, size: WinSize) -> Menu {
    let (rows, cols) = (usize::from(size.rows), usize::from(size.cols).max(1));
    let lay_out = |url, yes| {
        let (text, keys) = lay_out(session, key, questions, selected, Room { url, yes });
        // After the last line the cursor needs one, too.
        let end = height(&text, cols);
        let too_many = end.saturating_sub(rows);
        (
            Menu {
                text,
                takes_yes: yes,
                keys,
                end: end.min(rows),
            },
            too_many,
        )
    };
    let (full, too_many) = lay_out(usize::MAX, true);
    let Some(question) = questions.first().filter(|_| too_many > 0) else {
        return full;
    };
    let before = INDENT + question.method.len() + 1;
    let target = before + question.url.len() + cut(question.hidden).len();
    let room = target.div_ceil(cols).saturating_sub(too_many).max(1) * cols;
    let longest = cut(question.url.len().saturating_add(question.hidden)).len();
    let url = room.saturating_sub(before + longest);
    let host = question.url.find("://").map_or(0, |at| at + "://".len());
    let path = question.url[host..]
        .find('/')
        .map_or(question.url.len(), |at| host + at);
    let least = question.url.len().min(path + LEAST_PATH);
    match lay_out(url, true) {
        (menu, 0) if url >= least => menu,
        _ => lay_out(url, false).0,
    }
}

/// The same without colors.
pub(crate) fn without_colors(text: &str) -> String {
    text.replace(YES, BOLD).replace(NO, BOLD)
}

/// The same for a terminal that has no characters for the signs. Nothing of the agent's is changed by this, because that
/// is ASCII.
pub(crate) fn without_signs(text: &str) -> String {
    text.replace(HELP, "arrows and Enter, or a key").replace(SELECTED, ">")
}

/// Stands for the rest of a URL.
fn cut(hidden: usize) -> String {
    match hidden {
        0 => String::new(),
        _ => format!("... ({hidden} more characters)"),
    }
}

const INDENT: usize = 2;
/// How keys look, and those that are a yes or a no.
const BOLD: &str = "\x1b[1m";
const YES: &str = "\x1b[1;32m";
const NO: &str = "\x1b[1;31m";
const FAINT: &str = "\x1b[2m";
const HELP: &str = "↑ ↓ and Enter, or a key";
const SELECTED: &str = "❯";
/// How much of a path has to be on the screen, if there is that much.
const LEAST_PATH: usize = 20;

/// How many lines `menu` takes in a terminal that is `cols` wide.
fn height(menu: &str, cols: usize) -> usize {
    let looks = ["\x1b[H", BOLD, YES, NO, FAINT, "\x1b[0m"];
    let plain = looks.iter().fold(menu.to_owned(), |text, look| text.replace(look, ""));
    plain.split("\r\n").map(|line| line.width().div_ceil(cols).max(1)).sum()
}

/// Returns the text and the keys in it.
fn lay_out(session: Names<'_>, key: Key, questions: &[Question], selected: u8, room: Room) -> (String, Vec<u8>) {
    let words = questions.first().map(Words::new);
    let answers: Vec<_> = words
        .iter()
        .flat_map(|words| &words.choices)
        .filter(|choice| room.yes || !choice.is_yes)
        .collect();
    let mut actions = vec![
        (
            b'd',
            "d".to_owned(),
            format!("leave: the agent goes on (back with moat attach {})", session.handle()),
        ),
        (b's', "s".to_owned(), "stop the agent and fetch its work".to_owned()),
    ];
    if let Some(byte) = key.byte() {
        actions.push((byte, key.to_string(), format!("send {key} to the agent")));
    }
    actions.push((BACK, "Esc".to_owned(), "back to the agent".to_owned()));
    let keys: Vec<_> = answers
        .iter()
        .map(|choice| choice.key as u8)
        .chain(actions.iter().map(|(byte, ..)| *byte))
        .collect();
    let selected = if keys.contains(&selected) { selected } else { BACK };

    let mut out = format!("\x1b[H\r\n  {BOLD}Moat\x1b[0m  session {session}  {FAINT}{HELP}\x1b[0m\r\n\r\n");
    if let Some(words) = &words {
        ask(&mut out, words, questions.len(), room);
        for Choice { key, is_yes, text, .. } in answers {
            let look = if *is_yes { YES } else { NO };
            choice(&mut out, look, &key.to_string(), text, selected == *key as u8);
        }
        out.push_str("\r\n");
    }
    let widest = actions.iter().map(|(_, name, _)| name.len()).max().unwrap_or(0);
    for (byte, name, what) in &actions {
        choice(&mut out, BOLD, &format!("{name:widest$}"), what, selected == *byte);
    }
    (out, keys)
}

fn choice(out: &mut String, look: &str, key: &str, what: &str, is_selected: bool) {
    let _ = if is_selected {
        write!(out, "  {look}{SELECTED} {key}  {what}\x1b[0m\r\n")
    } else {
        write!(out, "    {look}{key}\x1b[0m  {what}\r\n")
    };
}

/// A question in words, for the menu and for the page of `moat web`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Words {
    pub question: u64,
    /// The request that is shown.
    pub request: Option<u64>,
    /// The question is these three. The name in the middle stands out.
    pub before: String,
    pub name: String,
    pub after: &'static str,
    pub method: String,
    pub url: String,
    /// How many characters of the URL come after that.
    pub hidden: usize,
    /// A line each.
    pub notes: Vec<String>,
    pub choices: Vec<Choice>,
}

/// What the user can say, and the key for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Choice {
    pub key: char,
    #[serde(skip)]
    pub answer: Answer,
    pub is_yes: bool,
    pub text: String,
}

impl Words {
    pub(crate) fn new(question: &Question) -> Self {
        let (before, name, after, yes) = match &question.about {
            About::Destination { host, sends: false, .. } => (
                "May the agent read from ".to_owned(),
                host,
                "?",
                "yes, for this session: read everything there".to_owned(),
            ),
            About::Destination { host, sends: true, .. } => (
                "May the agent send data to ".to_owned(),
                host,
                "?",
                "yes, for this session: send and read everything there".to_owned(),
            ),
            About::Upload { by, sent, more } => (
                format!("The agent has sent {} because of ", Size(*sent)),
                by,
                ". May it send more?",
                format!("yes, this request and {} more", Size(*more)),
            ),
        };
        let mut notes = Vec::new();
        match question.length {
            Some(0) => {}
            Some(length) => notes.push(format!("with {} of data", Size(length))),
            None => notes.push("with data, and it does not say how much".to_owned()),
        }
        if let About::Destination { encrypted, rule, .. } = &question.about {
            if !encrypted {
                notes.push("not encrypted: others on the way can read and change it".to_owned());
            }
            if let Some(rule) = rule {
                notes.push(format!("rule {rule} in moat.toml says to ask"));
            }
        }
        if question.request.is_none() {
            notes.push("It does not wait any more. An answer holds for the next ones".to_owned());
        }
        let choices = [
            ('y', yes.as_str()),
            ('o', "yes, but only this request"),
            ('p', "yes, and add a rule to moat.toml"),
            ('n', "no, not in this session"),
            ('x', "no, and ask nothing more in this session"),
        ];
        let choices = choices.into_iter().filter_map(|(key, text)| {
            let answer = answer(question, key as u8)?;
            Some(Choice {
                key,
                answer,
                is_yes: answer.is_yes(),
                text: text.to_owned(),
            })
        });
        Self {
            question: question.id,
            request: question.request,
            before,
            name: name.clone(),
            after,
            method: question.method.clone(),
            url: question.url.clone(),
            hidden: question.hidden,
            notes,
            choices: choices.collect(),
        }
    }
}

/// The question without its answers.
fn ask(out: &mut String, words: &Words, open: usize, room: Room) {
    let count = if open > 1 {
        format!("  (1 of {open})")
    } else {
        String::new()
    };
    let url = words.url.get(..room.url).unwrap_or(&words.url);
    let rest = cut(words.url.len() - url.len() + words.hidden);
    let Words {
        before,
        name,
        after,
        method,
        ..
    } = words;
    let _ = write!(
        out,
        "  {before}\x1b[1m{name}\x1b[0m{after}{count}\r\n\r\n  {method} {url}{rest}\r\n"
    );
    for note in &words.notes {
        let _ = write!(out, "  {note}\r\n");
    }
    out.push_str("\r\n");
    if !room.yes {
        out.push_str("  To say yes, make the terminal larger\r\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES: Names<'_> = Names {
        name: "3f9a2c",
        label: None,
    };

    fn question(about: About) -> Question {
        Question {
            id: 1,
            request: Some(7),
            method: "GET".to_owned(),
            url: "https://docs.rs/serde".to_owned(),
            hidden: 0,
            length: Some(0),
            about,
        }
    }

    fn destination(sends: bool, rule: Option<usize>) -> Question {
        question(About::Destination {
            host: "docs.rs".to_owned(),
            encrypted: rule.is_none(),
            sends,
            rule,
        })
    }

    #[test]
    fn a_name_from_the_user_is_shown() {
        let label = "fix-login".parse().expect("a name");
        let names = Names::new("3f9a2c", Some(&label));
        let size = WinSize { rows: 24, cols: 80 };
        let menu = draw(names, Key::default(), &[], BACK, size).text;
        assert!(menu.contains("session fix-login (3f9a2c)"), "{menu}");
        assert!(menu.contains("(back with moat attach fix-login)"), "{menu}");
    }

    /// The menu without the bold print.
    fn text(questions: &[Question]) -> String {
        text_on(24, questions)
    }

    fn text_on(rows: u16, questions: &[Question]) -> String {
        draw(NAMES, Key::default(), questions, BACK, WinSize { rows, cols: 80 })
            .text
            .replace(YES, "")
            .replace(NO, "")
            .replace(BOLD, "")
            .replace(FAINT, "")
            .replace("\x1b[0m", "")
    }

    #[test]
    fn only_answers_that_make_sense_are_offered() {
        let upload = || {
            question(About::Upload {
                by: "the preset npm".to_owned(),
                sent: 9_990_000,
                more: 10_000_000,
            })
        };
        let gone = |question| Question {
            request: None,
            ..question
        };
        for (question, keys) in [
            (destination(false, None), "yopnx"),
            (destination(true, None), "yopnx"),
            (gone(destination(false, None)), "ypnx"),
            // Not encrypted, see below.
            (destination(false, Some(3)), "yonx"),
            (upload(), "ynx"),
        ] {
            let offered: String = (b'a'..=b'z')
                .filter(|&key| answer(&question, key).is_some())
                .map(char::from)
                .collect();
            let mut keys: Vec<_> = keys.chars().collect();
            let menu = text(std::slice::from_ref(&question));
            for key in "yopnx".chars() {
                assert_eq!(
                    menu.contains(&format!("\n    {key}  ")),
                    keys.contains(&key),
                    "{key}: {menu}"
                );
            }
            keys.sort_unstable();
            assert_eq!(offered, String::from_iter(keys));
            assert_eq!(answer(&question, b'Y'), Some(Answer::Session));
            // The keys of the menu itself.
            for key in *b"dsq\x1b\x11" {
                assert_eq!(answer(&question, key), None);
            }
        }
    }

    #[test]
    fn enter_stands_for_what_is_selected() {
        let size = |rows| WinSize { rows, cols: 80 };
        let menu =
            |selected, rows, questions: &[Question]| draw(NAMES, Key::default(), questions, selected, size(rows));
        let asks = [destination(false, None)];
        assert_eq!(menu(BACK, 24, &asks).keys, *b"yopnxds\x11\x1b");
        assert_eq!(menu(BACK, 24, &[]).keys, *b"ds\x11\x1b");
        // What is not there is not selected, such as an answer when nothing is asked any more.
        for (selected, questions, shown) in [
            (b'y', asks.as_slice(), "❯ y  yes, for this"),
            (b'n', &asks, "❯ n  no, not"),
            (BACK, &asks, "❯ Esc     back"),
            (b'y', &[], "❯ Esc     back"),
            (0x11, &[], "❯ Ctrl-Q  send"),
        ] {
            let menu = menu(selected, 24, questions).text;
            assert!(menu.contains(shown) && menu.matches(SELECTED).count() == 1, "{menu}");
            let plain = without_signs(&without_colors(&menu));
            assert!(plain.is_ascii() && !plain.contains("\x1b[1;3"), "{plain}");
        }
        // Where there is no room for a yes, none can be selected.
        let small = menu(b'y', 12, &asks);
        assert!(!small.takes_yes && small.keys == *b"nxds\x11\x1b", "{}", small.text);

        for (selected, up, want) in [
            (b'y', true, b'y'),
            (b'y', false, b'o'),
            (BACK, true, 0x11),
            (BACK, false, BACK),
            (b'?', false, BACK),
        ] {
            assert_eq!(Menu::next_to(b"yopnxds\x11\x1b", selected, up), want);
        }
        assert_eq!(Menu::next_to(b"", b'y', true), BACK);
    }

    #[test]
    fn a_question_says_what_it_is_about() {
        let read = text(&[destination(false, None), destination(true, None)]);
        assert!(read.contains("May the agent read from docs.rs?  (1 of 2)"), "{read}");
        assert!(read.contains("GET https://docs.rs/serde\r\n\r\n"), "{read}");
        let send = Question {
            length: Some(12_300),
            ..destination(true, Some(2))
        };
        let send = text(&[send]);
        for want in ["send data to docs.rs?\r\n", "12.3 kB", "not encrypted", "rule 2 in"] {
            assert!(send.contains(want), "{want}: {send}");
        }
        let nothing = text(&[]);
        assert!(!nothing.contains('?') && nothing.contains("d       leave"), "{nothing}");
    }

    #[test]
    fn it_fits_on_a_small_terminal() {
        let host = format!("{}.example", ["x".repeat(60).as_str(); 4].join("."));
        let start = format!("https://{host}/");
        let longest = |rule| {
            let mut question = Question {
                method: "X".repeat(23),
                url: format!("{start}{}", "y".repeat(900)),
                hidden: 99_000,
                length: None,
                ..destination(true, rule)
            };
            if let About::Destination { host: shown, .. } = &mut question.about {
                shown.clone_from(&host);
            }
            question
        };
        for (question, rows) in [(longest(None), 24), (longest(None), 30), (longest(Some(1)), 27)] {
            let menu = text_on(rows, std::slice::from_ref(&question));
            assert!(height(&menu, 80) <= rows.into(), "{menu}");
            assert!(menu.contains(&format!("send data to {host}?")), "{menu}");
            assert!(
                menu.contains(" more characters)\r\n  with data") && menu.contains("\n    n  no"),
                "{menu}"
            );
        }
        // With one row less there is no yes, instead of a yes to a URL without its host and the start of its path.
        for (rows, takes_yes) in [(26, true), (25, false), (15, false)] {
            let size = WinSize { rows, cols: 80 };
            let menu = draw(NAMES, Key::default(), &[longest(None)], BACK, size);
            assert_eq!(menu.takes_yes, takes_yes, "{rows}: {}", menu.text);
            assert_eq!(menu.text.contains("  yes, "), takes_yes, "{rows}: {}", menu.text);
            let path = menu.text.contains(&format!("{start}{}", "y".repeat(LEAST_PATH - 1)));
            assert!(path || !takes_yes, "{rows}: {}", menu.text);
            assert!(menu.text.contains("no, and ask nothing more"), "{rows}: {}", menu.text);
        }
        // A long URL alone does not take the yes away on a usual terminal.
        let long = Question {
            url: format!("https://docs.rs/{}", "y".repeat(900)),
            hidden: 99_000,
            ..destination(true, None)
        };
        let size = WinSize { rows: 24, cols: 80 };
        assert!(draw(NAMES, Key::default(), &[long], BACK, size).takes_yes);
        let wide = text_on(60, &[longest(None)]);
        assert!(wide.contains("yyy... (99000 more characters)\r\n"), "{wide}");
        let usual = text(&[destination(false, None)]);
        assert!(
            usual.contains("GET https://docs.rs/serde\r\n") && height(&usual, 80) <= 24,
            "{usual}"
        );
    }
}
