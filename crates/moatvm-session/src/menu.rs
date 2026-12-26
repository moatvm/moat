//! What Moat's menu says, and what the keys in it mean. The agent never sees it.

use std::fmt::Write;

use moatvm_policy::Size;
use moatvm_proto::WinSize;
use moatvm_proxy::{About, Answer, Question};

use crate::keys::Key;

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

/// The menu, with the first of the open questions if there are any. Everything the agent has a part in is printable
/// ASCII, see [`Question`].
///
/// The agent chooses how long the URL is, and must not push the question out of the terminal with it. So the URL gets the
/// room that everything else leaves.
pub(crate) fn draw(session: &str, key: Key, questions: &[Question], size: WinSize) -> String {
    let full = lay_out(session, key, questions, usize::MAX);
    let (rows, cols) = (usize::from(size.rows), usize::from(size.cols).max(1));
    // After the last line the cursor needs one, too.
    let too_many = height(&full, cols).saturating_sub(rows);
    let Some(question) = questions.first().filter(|_| too_many > 0) else {
        return full;
    };
    let target = INDENT + question.method.len() + 1 + question.url.len();
    let room = target.div_ceil(cols).saturating_sub(too_many).max(1) * cols;
    let url = room.saturating_sub(INDENT + question.method.len() + 1 + CUT.len());
    lay_out(session, key, questions, url)
}

const INDENT: usize = 2;
/// Stands for the rest of a URL.
const CUT: &str = "...";

/// How many lines `menu` takes in a terminal that is `cols` wide.
fn height(menu: &str, cols: usize) -> usize {
    let plain = menu.replace("\x1b[H", "").replace("\x1b[1m", "").replace("\x1b[0m", "");
    plain.split("\r\n").map(|line| line.len().div_ceil(cols).max(1)).sum()
}

fn lay_out(session: &str, key: Key, questions: &[Question], url: usize) -> String {
    let mut out = format!("\x1b[H\r\n  \x1b[1mMoat\x1b[0m  session {session}\r\n\r\n");
    if let Some(question) = questions.first() {
        ask(&mut out, question, questions.len(), url);
    }
    let key = key.to_string();
    for (name, what) in [
        (
            "d",
            format!("leave: the agent goes on (back with moat attach {session})"),
        ),
        ("s", "stop the agent and fetch its work".to_owned()),
        (key.as_str(), format!("send {key} to the agent")),
        ("Esc", "back to the agent".to_owned()),
    ] {
        choice(&mut out, name, &what);
    }
    out
}

fn choice(out: &mut String, key: &str, what: &str) {
    let _ = write!(out, "  \x1b[1m{key}\x1b[0m  {what}\r\n");
}

/// At most `url` characters of the URL are shown.
fn ask(out: &mut String, question: &Question, open: usize, url: usize) {
    let (what, yes) = match &question.about {
        About::Destination { host, sends: false, .. } => (
            format!("May the agent read from \x1b[1m{host}\x1b[0m?"),
            "yes, for this session: read everything there".to_owned(),
        ),
        About::Destination { host, sends: true, .. } => (
            format!("May the agent send data to \x1b[1m{host}\x1b[0m?"),
            "yes, for this session: send and read everything there".to_owned(),
        ),
        About::Upload { by, sent, more } => (
            format!(
                "The agent has sent {} because of \x1b[1m{by}\x1b[0m. May it send more?",
                Size(*sent)
            ),
            format!("yes, this request and {} more", Size(*more)),
        ),
    };
    let count = if open > 1 {
        format!("  (1 of {open})")
    } else {
        String::new()
    };
    let _ = write!(out, "  {what}{count}\r\n\r\n  {} ", question.method);
    match question.url.get(..url) {
        Some(start) => {
            let _ = write!(out, "{start}{CUT}\r\n");
        }
        None => {
            let _ = write!(out, "{}\r\n", question.url);
        }
    }
    match question.length {
        Some(0) => {}
        Some(length) => {
            let _ = write!(out, "  with {} of data\r\n", Size(length));
        }
        None => out.push_str("  with data, and it does not say how much\r\n"),
    }
    if let About::Destination { encrypted, rule, .. } = &question.about {
        if !encrypted {
            out.push_str("  not encrypted: others on the way can read and change it\r\n");
        }
        if let Some(rule) = rule {
            let _ = write!(out, "  rule {rule} in moat.toml says to ask\r\n");
        }
    }
    if question.request.is_none() {
        out.push_str("  It does not wait any more. An answer holds for the next ones\r\n");
    }
    out.push_str("\r\n");
    for (key, what) in [
        (b'y', yes.as_str()),
        (b'o', "yes, but only this request"),
        (b'p', "yes, and add a rule to moat.toml"),
        (b'n', "no, not in this session"),
        (b'x', "no, and ask nothing more in this session"),
    ] {
        if answer(question, key).is_some() {
            choice(out, &char::from(key).to_string(), what);
        }
    }
    out.push_str("\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(about: About) -> Question {
        Question {
            id: 1,
            request: Some(7),
            method: "GET".to_owned(),
            url: "https://docs.rs/serde".to_owned(),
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

    /// The menu without the bold print.
    fn text(questions: &[Question]) -> String {
        text_on(24, questions)
    }

    fn text_on(rows: u16, questions: &[Question]) -> String {
        draw("3f9a2c", Key::default(), questions, WinSize { rows, cols: 80 })
            .replace("\x1b[1m", "")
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
                    menu.contains(&format!("\n  {key}  ")),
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
        assert!(!nothing.contains('?') && nothing.contains("d  leave"), "{nothing}");
    }

    #[test]
    fn it_fits_on_a_small_terminal() {
        let host = format!("{}.example", ["x".repeat(60).as_str(); 4].join("."));
        let start = format!("https://{host}/");
        let longest = |rule| {
            let mut question = Question {
                method: "X".repeat(23),
                url: format!("{start}{} (99999 more characters)", "y".repeat(900)),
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
                menu.contains("...\r\n  with data") && menu.contains("\n  n  no"),
                "{menu}"
            );
        }
        let wide = text_on(60, &[longest(None)]);
        assert!(wide.contains("(99999 more characters)\r\n"), "{wide}");
        let usual = text(&[destination(false, None)]);
        assert!(
            usual.contains("GET https://docs.rs/serde\r\n") && height(&usual, 80) <= 24,
            "{usual}"
        );
    }
}
