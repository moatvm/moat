//! Whether the user agrees to the policy that comes with the repository.

use std::path::Path;

use moatvm_policy::{Effect, Item, Policy, Term};
use moatvm_session::agreed::{Agreements, policy_of};
use moatvm_session::tell::{self, Look, Style};
use moatvm_session::{Error, Repository};

use crate::ask::{Choice, ask, can_ask};

/// The text of `moat.toml`, if the session shall use it. The caller must not read the file again: this is the text the
/// user has agreed to.
///
/// With `trusted` nobody is asked, and nothing is remembered.
pub fn policy_file(repository: &Repository, state: &Path, trusted: bool) -> Result<Option<String>, Error> {
    let Some(text) = repository.policy_file()? else {
        return Ok(None);
    };
    let policy = policy_of(&text)?;
    if trusted {
        return Ok(Some(text));
    }
    let mut agreements = Agreements::of(repository, state)?;
    if agreements.cover(&policy) {
        return Ok(Some(text));
    }

    let last = agreements.last();
    let shown = describe(&policy, last.as_ref());
    let what = if last.is_some() { "has changed" } else { "is new" };
    if !can_ask() {
        return Err(Error::Invalid(format!(
            "moat.toml in this repository {what}, and nobody has agreed to it:\n{shown}\n\
             Start moat run at a terminal once and say yes, or use --trust-policy if nobody else can change the file"
        )));
    }
    show(what, &shown);
    match ask("Use it?", &ANSWERS)? {
        YES => {
            agreements.add(&text)?;
            Ok(Some(text))
        }
        WITHOUT => Ok(None),
        _ => Err(Error::Invalid(
            "stopped: moat.toml is not agreed to, and nothing was started".to_owned(),
        )),
    }
}

const YES: usize = 0;
const WITHOUT: usize = 1;
const ANSWERS: [Choice; 3] = [
    Choice {
        key: 'y',
        word: "yes",
        text: "yes",
    },
    Choice {
        key: 'w',
        word: "without",
        text: "go on without the file",
    },
    Choice {
        key: 'n',
        word: "no",
        text: "stop",
    },
];

/// Shows the list, before the question.
fn show(what: &str, shown: &str) {
    let intro = format!("moat.toml in this repository {what}. This is what it lets the agent do:");
    let (rows, cols) = tell::size();
    let Some(style) = Style::of_stderr() else {
        tell::plain(&format!("{intro}\n{shown}"));
        // The line before the list, the note and the question.
        if let Some(note) = scrolled(shown, rows, cols, 4) {
            tell::plain(&note);
        }
        return;
    };
    tell::note(&intro);
    let lines: String = shown
        .lines()
        .map(|line| format!("    {}\n", paint(style, line)))
        .collect();
    tell::write(&format!("\n{lines}"));
    // Two lines before the list and one between, the note, and the question with its answers and what is around them.
    if let Some(note) = scrolled(shown, rows, cols, 12) {
        tell::write(&format!("\n    {}\n", style.paint(Look::Strong, note.trim_start())));
    }
}

/// A line of [`describe`] in the color of the signs that it starts with. They stay, for those who see no colors.
fn paint(style: Style, line: &str) -> String {
    let mut signs = line.chars();
    let look = match (signs.next(), signs.next()) {
        // It is gone, so it opens nothing.
        (Some('-'), _) => Look::Bad,
        (_, Some('!')) => Look::Attention,
        (Some('+'), _) => Look::Good,
        _ => return line.to_owned(),
    };
    style.paint(look, line)
}

/// The terms of `policy`, one per line, with a `!` at what opens a host without the checks of a preset. If the user has
/// agreed to another policy before, a `+` says what is new or somewhere else, and a `-` what was there before.
fn describe(policy: &Policy, last: Option<&Policy>) -> String {
    let terms = policy.terms();
    let mut lines: Vec<_> = match last.map(Policy::terms) {
        None => terms.iter().map(|term| line(' ', term)).collect(),
        Some(before) => {
            let kinds: [fn(&Item) -> bool; 4] = [
                |item| matches!(item, Item::Limit(..)),
                |item| matches!(item, Item::Preset(_)),
                |item| matches!(item, Item::Rule(_)),
                |item| matches!(item, Item::Mode(_)),
            ];
            let of = |terms: &[Term], is: fn(&Item) -> bool| -> Vec<Term> {
                terms.iter().filter(|term| is(&term.item)).cloned().collect()
            };
            kinds
                .into_iter()
                .flat_map(|is| compare(&of(&before, is), &of(&terms, is)))
                .collect()
        }
    };
    if terms.iter().filter(|term| matches!(term.item, Item::Rule(_))).count() > 1 {
        lines.push("   of the rules, the first one that matches decides".to_owned());
    }
    let disarming = terms.iter().filter(|term| term.effect == Effect::Disarms).count();
    if disarming > 0 {
        let of = if disarming == 1 {
            "1 line opens"
        } else {
            &format!("{disarming} lines open")
        };
        lines.push(format!(" ! {of} something without the checks of a preset"));
    }
    lines.join("\n")
}

/// Everything between what two lists have in common at their start and at their end. The order of rules matters, so one
/// that has moved is not the same as before. This can mark more than has changed, but never less.
fn compare(before: &[Term], now: &[Term]) -> Vec<String> {
    let same = |(a, b): &(&Term, &Term)| a == b;
    let start = before.iter().zip(now).take_while(same).count();
    let (old, new) = (&before[start..], &now[start..]);
    let end = old.iter().rev().zip(new.iter().rev()).take_while(same).count();
    let lines = |sign, terms: &[Term]| terms.iter().map(|term| line(sign, term)).collect::<Vec<_>>();
    [
        lines(' ', &now[..start]),
        lines('-', &old[..old.len() - end]),
        lines('+', &new[..new.len() - end]),
        lines(' ', &new[new.len() - end..]),
    ]
    .concat()
}

fn line(sign: char, term: &Term) -> String {
    let attention = if term.effect == Effect::Disarms { '!' } else { ' ' };
    format!("{sign}{attention} {:<7} {}", term.item.kind(), term.item)
}

/// What to say if the start of the list has left a screen of this size, on which a long line takes several rows.
///
/// `around` is how many rows are taken by what is not in the list.
fn scrolled(shown: &str, rows: usize, cols: usize, around: usize) -> Option<String> {
    let of_a_line = |line: &str| (line.len() + "moat: ".len()).div_ceil(cols.max(1));
    let all: usize = shown.lines().map(of_a_line).sum();
    (all + around > rows).then(|| {
        format!(
            "   These are {} lines. Scroll up to see all of them",
            shown.lines().count()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Policy {
        policy_of(text).expect(text)
    }

    #[test]
    fn what_opens_something_stands_out() {
        let style = Style::of(true);
        for (line, code) in [
            ("+  preset  npm", "32"),
            ("+! mode    allow", "33"),
            (" ! mode    allow", "33"),
            ("-! mode    allow", "31"),
        ] {
            assert_eq!(paint(style, line), format!("\x1b[{code}m{line}\x1b[0m"));
            assert_eq!(paint(Style::of(false), line), line);
        }
        assert_eq!(paint(style, "   preset  npm"), "   preset  npm");
    }

    #[test]
    fn what_is_new_and_what_is_gone() {
        let rule = |host: &str, action: &str| format!("[[network.rule]]\nhost = '{host}'\naction = '{action}'\n");
        let old = format!("[network]\npresets = ['npm']\n{}", rule("api.github.com", "deny"));
        let new = format!(
            "[network]\npresets = ['npm', 'pypi']\n{}",
            rule("api.anthropic.com", "allow")
        );
        assert_eq!(
            describe(&read(&new), None).lines().collect::<Vec<_>>(),
            [
                "   preset  npm",
                "   preset  pypi",
                " ! allow   everything at api.anthropic.com, without the checks of the preset anthropic",
                " ! 1 line opens something without the checks of a preset",
            ]
        );
        assert_eq!(
            describe(&read(&new), Some(&read(&old)))
                .lines()
                .take(4)
                .collect::<Vec<_>>(),
            [
                "   preset  npm",
                "+  preset  pypi",
                "-  deny    everything at api.github.com",
                "+! allow   everything at api.anthropic.com, without the checks of the preset anthropic",
            ]
        );
    }

    /// The file can put a harmless line next to what matters.
    #[test]
    fn no_change_goes_unmarked() {
        let rule = |host: &str, more: &str| format!("[[network.rule]]\nhost = '{host}'\n{more}\n");
        let deny = rule("up.a.example", "action = 'deny'");
        let allow = rule("*.a.example", "action = 'allow'");
        let harmless = rule("x.example", "action = 'deny'");
        let marked = |before: &str, now: &str| {
            let shown = describe(&read(now), Some(&read(before)));
            let new: Vec<_> = shown
                .lines()
                .filter(|line| line.starts_with('+'))
                .map(str::to_owned)
                .collect();
            new.join("\n")
        };
        let swapped = marked(&format!("{deny}{allow}"), &format!("{allow}{deny}{harmless}"));
        assert!(swapped.contains("at *.a.example"), "{swapped}");
        // Only one has come, in between.
        let one = marked(&format!("{deny}{allow}"), &format!("{deny}{harmless}{allow}"));
        assert_eq!(one, "+  deny    everything at x.example");
        // They look the same, because the path is cut.
        let path = |c: char| {
            let path = format!("/{}{c}{}", "x".repeat(300), "x".repeat(300));
            rule("a.example", &format!("path = '{path}'\naction = 'allow'"))
        };
        assert_ne!(marked(&path('a'), &path('b')), "");
        let limit = |size: &str| rule("a.example", &format!("upload = '{size}'\naction = 'allow'"));
        assert!(marked(&limit("1200 kB"), &limit("1234 kB")).contains("1234 kB"));
    }

    #[test]
    fn a_list_that_has_left_the_screen_says_so() {
        let mut methods = String::new();
        for _ in 0..5000 {
            methods += "'GET', ";
        }
        let text = format!(
            "[network]\nmode = 'allow'\n[[network.rule]]\nhost = 'a.example'\naction = 'allow'\nmethods = [{methods}]"
        );
        let shown = describe(&read(&text), None);
        assert_eq!(scrolled(&shown, 24, 80, 4), None, "{shown}");
        assert!(scrolled(&shown, 12, 20, 4).is_some());
        let rules = "[[network.rule]]\nhost = 'a.example'\naction = 'allow'\n".repeat(100);
        let note = scrolled(&describe(&read(&rules), None), 24, 80, 4).expect("a note");
        assert!(note.contains("101 lines"), "{note}");
    }
}
