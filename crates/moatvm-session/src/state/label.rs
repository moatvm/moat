//! What the user calls a session, on top of its six digits. See `docs/attach.md`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// How long a name can be.
const MAX: usize = 40;

/// Whether something is called like a session: six hexadecimal digits.
pub(crate) fn is_name(name: &str) -> bool {
    name.len() == 6 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A name from the user. Everywhere else in Moat the name of a session is its digits. This one is safe in a branch, a
/// path and a terminal, and it is checked again when it is read from a file or a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Label(String);

impl Label {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Label {
    /// Why it cannot be a name, in words that come after it.
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let is_allowed = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-');
        let starts = text.starts_with(|c: char| c.is_ascii_lowercase());
        if !starts || text.ends_with('-') || text.len() > MAX || !text.bytes().all(is_allowed) {
            return Err(format!(
                "a name has lowercase letters, digits and -, starts with a letter, does not end with -, and has at most \
                 {MAX} characters"
            ));
        }
        if text == "prune" {
            return Err("moat log prune is a command".to_owned());
        }
        if is_name(text) {
            return Err("this could be the six digits of a session".to_owned());
        }
        Ok(Self(text.to_owned()))
    }
}

impl TryFrom<String> for Label {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl From<Label> for String {
    fn from(label: Label) -> Self {
        label.0
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Both names of a session. As text that is `fix-login (4be1c0)`, or only the digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Names<'a> {
    /// The six digits.
    pub name: &'a str,
    pub label: Option<&'a Label>,
}

/// How something that the user has typed fits a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fit {
    /// It is one of its names, or both as in its branch.
    Whole,
    /// It is the start of one.
    Start,
}

impl<'a> Names<'a> {
    pub fn new(name: &'a str, label: Option<&'a Label>) -> Self {
        Self { name, label }
    }

    /// What the user types to get to this session.
    pub fn handle(self) -> &'a str {
        self.label.map_or(self.name, Label::as_str)
    }

    /// The branch for the result.
    pub fn branch(self) -> String {
        format!("moat/{}", self.in_branch())
    }

    fn in_branch(self) -> String {
        match self.label {
            Some(label) => format!("{label}-{}", self.name),
            None => self.name.to_owned(),
        }
    }

    pub(crate) fn fit(self, typed: &str) -> Option<Fit> {
        let label = self.label.map(Label::as_str);
        if typed == self.name || Some(typed) == label || typed == self.in_branch() {
            Some(Fit::Whole)
        } else if self.name.starts_with(typed) || label.is_some_and(|label| label.starts_with(typed)) {
            Some(Fit::Start)
        } else {
            None
        }
    }
}

impl fmt::Display for Names<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.label {
            Some(label) => write!(f, "{label} ({})", self.name),
            None => f.write_str(self.name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_can_be_a_name() {
        let longest = "a".repeat(MAX);
        for name in ["a", "fix-login", "a1", "v2-0", "fa", "facade1", "decade-", &longest] {
            let allowed = !name.ends_with('-');
            assert_eq!(name.parse::<Label>().is_ok(), allowed, "{name}");
            let json = serde_json::to_string(name).expect("encode");
            let read = serde_json::from_str::<Label>(&json);
            assert_eq!(read.is_ok(), allowed, "{name}");
            if let Ok(label) = read {
                assert_eq!(serde_json::to_string(&label).expect("encode"), json);
            }
        }
        let too_long = "a".repeat(MAX + 1);
        for name in [
            "", "-", "-a", "1a", "A", "fixLogin", "a b", "a_b", "a.b", "a/b", "../a", "ä", "a\n", "a\x1b[2J", "prune",
            "facade", "decade", &too_long,
        ] {
            assert!(name.parse::<Label>().is_err(), "{name:?}");
            let json = serde_json::to_string(name).expect("encode");
            assert!(serde_json::from_str::<Label>(&json).is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_session_with_both_names() {
        let label = "fix-login".parse().expect("a name");
        let (both, digits) = (Names::new("4be1c0", Some(&label)), Names::new("4be1c0", None));
        assert_eq!(
            [both.to_string(), both.branch(), both.handle().to_owned()],
            ["fix-login (4be1c0)", "moat/fix-login-4be1c0", "fix-login"]
        );
        assert_eq!(
            [digits.to_string(), digits.branch(), digits.handle().to_owned()],
            ["4be1c0", "moat/4be1c0", "4be1c0"]
        );
        for (typed, want) in [
            ("4be1c0", Some(Fit::Whole)),
            ("fix-login", Some(Fit::Whole)),
            ("fix-login-4be1c0", Some(Fit::Whole)),
            ("4b", Some(Fit::Start)),
            ("fix", Some(Fit::Start)),
            ("fix-login-4", None),
            ("login", None),
        ] {
            assert_eq!(both.fit(typed), want, "{typed}");
        }
        assert_eq!(digits.fit("fix"), None);
    }
}
