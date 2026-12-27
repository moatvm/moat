//! What a policy means, for a person who has to agree to it.

use std::fmt;

use crate::{Action, HostName, HostPattern, Limit, Mode, Policy, Preset, Rule};

/// One thing that a policy says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Term {
    pub effect: Effect,
    /// What it says exactly. The text can leave something out, so two terms are the same only if this is.
    pub item: Item,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// How much may be uploaded: with a preset, or otherwise.
    Limit(Option<Preset>, Limit),
    Preset(Preset),
    Rule(Rule),
    Mode(Mode),
}

/// What a [`Term`] does, compared with having no policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// It only takes away.
    Narrows,
    /// It opens something, within limits that somebody has thought about.
    Opens,
    /// It opens something without the checks that a preset has for it.
    Disarms,
}

impl Policy {
    /// What this policy says. The rules are in the order of the file, because the first one that matches decides. The mode
    /// comes last, as it does when the policy is applied.
    pub fn terms(&self) -> Vec<Term> {
        let mut items = Vec::new();
        if self.uploads.default != Limit::None {
            items.push(Item::Limit(None, self.uploads.default));
        }
        items.extend(
            self.uploads
                .presets
                .iter()
                .map(|&(preset, limit)| Item::Limit(Some(preset), limit)),
        );
        items.extend(self.presets.iter().copied().map(Item::Preset));
        items.extend(self.rules.iter().cloned().map(Item::Rule));
        // Without a mode in the file it is this one, or the user is asked.
        if self.mode != Mode::Deny {
            items.push(Item::Mode(self.mode));
        }
        let terms = items.into_iter().map(|item| Term {
            effect: item.effect(),
            item,
        });
        terms.collect()
    }

    /// Whether the policy lets the agent do anything that it could not do without one.
    pub fn opens(&self) -> bool {
        self.terms().iter().any(|term| term.effect != Effect::Narrows)
    }
}

impl Item {
    fn effect(&self) -> Effect {
        match self {
            Self::Limit(..) | Self::Mode(Mode::Deny | Mode::Ask) => Effect::Narrows,
            Self::Mode(Mode::Allow) | Self::Preset(Preset::AnthropicSubscription | Preset::OpenAiSubscription) => {
                Effect::Disarms
            }
            Self::Preset(_) => Effect::Opens,
            Self::Rule(rule) if rule.action == Action::Deny => Effect::Narrows,
            Self::Rule(rule) if replaced(&rule.host).is_some() => Effect::Disarms,
            Self::Rule(_) => Effect::Opens,
        }
    }

    /// The word in front of the text: `limit`, `preset`, `allow`, `ask`, `deny` or `mode`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Limit(..) => "limit",
            Self::Preset(_) => "preset",
            Self::Rule(rule) => match rule.action {
                Action::Allow => "allow",
                Action::Ask => "ask",
                Action::Deny => "deny",
            },
            Self::Mode(_) => "mode",
        }
    }
}

/// The first preset that is about a host of `pattern`. A rule for it comes first, and with it the checks of the preset
/// are gone.
fn replaced(pattern: &HostPattern) -> Option<Preset> {
    Preset::ALL.into_iter().find(|preset| {
        let mut hosts = preset.hosts().iter().filter_map(|host| HostName::parse(host));
        hosts.any(|host| pattern.matches(&host))
    })
}

impl fmt::Display for Item {
    /// One line of printable ASCII that is not very long, whoever has written the policy.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limit(None, limit) => write!(f, "default {}", Shown(*limit)),
            Self::Limit(Some(preset), limit) => write!(f, "{preset} {}", Shown(*limit)),
            Self::Preset(preset) => {
                preset.fmt(f)?;
                if self.effect() == Effect::Disarms {
                    f.write_str(", which lets every account through")?;
                }
                Ok(())
            }
            Self::Rule(rule) => {
                rule.fmt(f)?;
                match replaced(&rule.host) {
                    Some(preset) if rule.action != Action::Deny => {
                        write!(f, ", without the checks of the preset {preset}")
                    }
                    _ => Ok(()),
                }
            }
            Self::Mode(Mode::Deny) => f.write_str("deny"),
            Self::Mode(Mode::Ask) => f.write_str("ask"),
            Self::Mode(Mode::Allow) => f.write_str("allow: everything that no rule and no preset is about"),
        }
    }
}

impl fmt::Display for Rule {
    /// What the rule is about, without its action.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.methods {
            None => f.write_str("everything at ")?,
            Some(methods) => {
                // The file can repeat them as often as it likes.
                let mut names: Vec<&str> = Vec::new();
                for method in methods {
                    if !names.contains(&method.as_str()) {
                        names.push(method);
                    }
                }
                write!(f, "{} ", names.join(", "))?;
            }
        }
        self.host.fmt(f)?;
        if let Some(path) = &self.path {
            path.fmt(f)?;
        }
        if self.http && self.action == Action::Allow {
            f.write_str(", also unencrypted")?;
        }
        match self.upload {
            None => Ok(()),
            Some(limit) => write!(f, ", upload {}", Shown(limit)),
        }
    }
}

struct Shown(Limit);

impl fmt::Display for Shown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            // As exactly as in the file, which has no units below this one.
            Limit::Bytes(bytes) if bytes % 1_000_000 != 0 => write!(f, "at most {} kB", bytes / 1000),
            Limit::Bytes(bytes) => write!(f, "at most {} MB", bytes / 1_000_000),
            Limit::None => f.write_str("without a limit"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Policy {
        Policy::from_toml(text, Mode::Deny).expect(text)
    }

    #[test]
    fn everything_in_the_order_it_applies() {
        let policy = read(
            r#"
            [network]
            mode = "allow"
            presets = ["npm", "anthropic:subscription", "github-read"]
            [network.upload]
            default = "10 MB"
            npm = "none"
            [[network.rule]]
            host = "*.anthropic.com"
            action = "allow"
            [[network.rule]]
            host = "api.stripe.com"
            methods = ["GET", "HEAD", "GET"]
            path = "/v1/*/a b/**"
            http = true
            upload = "1234 kB"
            action = "allow"
            [[network.rule]]
            host = "api.github.com"
            action = "deny"
            [[network.rule]]
            host = "a.example"
            action = "ask"
            "#,
        );
        let terms = policy.terms();
        let lines: Vec<_> = terms
            .iter()
            .map(|term| format!("{} {}", term.item.kind(), term.item))
            .collect();
        assert_eq!(
            lines,
            [
                "limit default at most 10 MB",
                "limit npm without a limit",
                "preset npm",
                "preset anthropic:subscription, which lets every account through",
                "preset github-read",
                "allow everything at *.anthropic.com, without the checks of the preset anthropic",
                "allow GET, HEAD api.stripe.com/v1/*/a%20b/**, also unencrypted, upload at most 1234 kB",
                "deny everything at api.github.com",
                "ask everything at a.example",
                "mode allow: everything that no rule and no preset is about",
            ]
        );
        let disarmed = terms.iter().filter(|term| term.effect == Effect::Disarms).count();
        assert_eq!(disarmed, 3);
    }

    #[test]
    fn what_opens() {
        let rule = |action| format!("[[network.rule]]\nhost = \"a.example\"\naction = \"{action}\"");
        for (text, want) in [
            (String::new(), false),
            ("[network]\nmode = \"deny\"".to_owned(), false),
            // Nothing leaves without a yes of the user.
            ("[network]\nmode = \"ask\"".to_owned(), false),
            ("[network.upload]\ndefault = \"1 MB\"".to_owned(), false),
            (rule("deny"), false),
            (rule("ask"), true),
            (rule("allow"), true),
            ("[network]\nmode = \"allow\"".to_owned(), true),
            ("[network]\npresets = [\"npm\"]".to_owned(), true),
        ] {
            assert_eq!(read(&text).opens(), want, "{text:?}");
        }
    }

    /// The text goes to the terminal of a user who has cloned the file from somebody.
    #[test]
    fn a_path_cannot_draw_or_hide_anything() {
        let long = "x".repeat(5000);
        for path in [
            "/a b",
            "/\u{202e}tsil",
            "/\u{a0}\u{3000}",
            "/ü",
            &format!("/{long}"),
            &format!("/{}", " ".repeat(5000)),
        ] {
            let policy = read(&format!(
                "[[network.rule]]\nhost = \"api.anthropic.com\"\npath = \"{path}\"\naction = \"allow\""
            ));
            let text = policy.terms()[0].item.to_string();
            assert!(text.bytes().all(|b| b == b' ' || b.is_ascii_graphic()), "{text:?}");
            assert!(text.len() < 400, "{}", text.len());
            assert!(text.ends_with(", without the checks of the preset anthropic"), "{text}");
        }
    }
}
