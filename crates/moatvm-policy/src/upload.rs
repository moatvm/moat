//! How much a session may send to where the policy lets it.

use std::fmt;

use crate::{Policy, Preset, Source};

/// The most bytes that may leave in a session: request lines, headers and bodies together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    Bytes(u64),
    None,
}

/// For everything that has no limit of its own.
pub(crate) const DEFAULT: Limit = Limit::Bytes(10_000_000);

const UNITS: [(&str, u64); 3] = [("GB", 1_000_000_000), ("MB", 1_000_000), ("kB", 1_000)];

impl Limit {
    /// Parses `10 MB`, `500kB` or `none`. `None` if it is something else, and for nothing at all: that would be a rule
    /// that allows what cannot be sent.
    pub fn parse(text: &str) -> Option<Self> {
        if text == "none" {
            return Some(Self::None);
        }
        let (number, unit) = UNITS
            .iter()
            .find_map(|&(name, unit)| Some((text.strip_suffix(name)?.trim_end_matches(' '), unit)))?;
        if !number.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let bytes = number.parse::<u64>().ok()?.checked_mul(unit)?;
        (bytes > 0).then_some(Self::Bytes(bytes))
    }
}

/// A number of bytes for people, rounded down.
pub struct Size(pub u64);

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match UNITS.iter().find(|&&(_, unit)| self.0 >= unit) {
            None => write!(f, "{} bytes", self.0),
            Some(&(name, unit)) => {
                let tenths = self.0 / (unit / 10);
                match tenths % 10 {
                    0 => write!(f, "{} {name}", tenths / 10),
                    rest => write!(f, "{}.{rest} {name}", tenths / 10),
                }
            }
        }
    }
}

/// The limits of a policy, besides those of its rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uploads {
    pub default: Limit,
    /// Presets with a limit that is not the one they come with.
    pub presets: Vec<(Preset, Limit)>,
}

impl Default for Uploads {
    fn default() -> Self {
        Self {
            default: DEFAULT,
            presets: Vec::new(),
        }
    }
}

impl Policy {
    /// How much may leave in a session because of `by`, to all hosts together.
    pub fn upload(&self, by: Source) -> Limit {
        let own = match by {
            Source::Rule(index) => self.rules.get(index).and_then(|rule| rule.upload),
            Source::Preset(preset) => {
                let set = self.uploads.presets.iter().find(|(name, _)| *name == preset);
                set.map(|&(_, limit)| limit).or(preset.upload())
            }
            Source::Mode => None,
        };
        own.unwrap_or(self.uploads.default)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mode;

    #[test]
    fn sizes() {
        for (text, want) in [
            ("10 MB", Some(Limit::Bytes(10_000_000))),
            ("10MB", Some(Limit::Bytes(10_000_000))),
            ("500 kB", Some(Limit::Bytes(500_000))),
            ("2 GB", Some(Limit::Bytes(2_000_000_000))),
            ("none", Some(Limit::None)),
            ("0 MB", None),
            ("", None),
            ("MB", None),
            ("10", None),
            ("-1 MB", None),
            ("+1 MB", None),
            ("1.5 MB", None),
            ("10 mb", None),
            ("10 MiB", None),
            ("None", None),
            ("99999999999999 GB", None),
        ] {
            assert_eq!(Limit::parse(text), want, "{text:?}");
        }
        for (bytes, want) in [
            (0, "0 bytes"),
            (999, "999 bytes"),
            (1_000, "1 kB"),
            (12_345, "12.3 kB"),
            (10_000_000, "10 MB"),
            (2_990_000_000, "2.9 GB"),
        ] {
            assert_eq!(Size(bytes).to_string(), want);
        }
    }

    #[test]
    fn whoever_allows_it_has_the_limit() {
        let rules = "
            [[network.rule]]
            host = \"*.example.com\"
            action = \"allow\"
            upload = \"1 MB\"
            [[network.rule]]
            host = \"b.example\"
            action = \"ask\"
        ";
        let policy = |limits: &str| Policy::from_toml(&format!("{limits}\n{rules}"), Mode::Deny).expect("valid policy");
        let mb = |n: u64| Limit::Bytes(n * 1_000_000);
        for (limits, by, want) in [
            ("", Source::Rule(0), mb(1)),
            ("", Source::Rule(1), mb(10)),
            ("", Source::Mode, mb(10)),
            ("", Source::Preset(Preset::Npm), mb(10)),
            ("", Source::Preset(Preset::Anthropic), Limit::None),
            ("", Source::Preset(Preset::AnthropicSubscription), Limit::None),
        ] {
            assert_eq!(policy(limits).upload(by), want, "{by:?}");
        }
        let limits = "[network.upload]\ndefault = \"2 MB\"\nnpm = \"none\"\nanthropic = \"3 MB\"";
        for (by, want) in [
            (Source::Rule(0), mb(1)),
            (Source::Rule(1), mb(2)),
            (Source::Mode, mb(2)),
            (Source::Preset(Preset::GithubRead), mb(2)),
            (Source::Preset(Preset::Npm), Limit::None),
            (Source::Preset(Preset::Anthropic), mb(3)),
            // The default is not meant for the API the agent runs on.
            (Source::Preset(Preset::AnthropicSubscription), Limit::None),
        ] {
            assert_eq!(policy(limits).upload(by), want, "{by:?}");
        }
        assert_eq!(Policy::default().upload(Source::Mode), mb(10));
    }
}
