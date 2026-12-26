//! The policy of a session: what the agent may reach. The resolver and the proxy decide by the same [`Policy`].
//!
//! The format and the order in which rules apply are in `docs/policy.md`.

mod file;
mod host;
mod path;
mod preset;
mod request;

pub use file::Error;
pub use host::{HostName, HostPattern};
pub use path::PathPattern;
pub use preset::Preset;
pub use request::RequestPath;

/// What happens to a request no rule and no preset is about.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// It is denied.
    #[default]
    Deny,
    /// The proxy holds it and asks the user.
    Ask,
    /// It is allowed.
    Allow,
}

/// What a rule does with a request it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Allow,
    Deny,
    Ask,
}

/// One `[[network.rule]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub host: HostPattern,
    /// The methods the rule is about, in upper case. `None`: all.
    pub methods: Option<Vec<String>>,
    /// The paths the rule is about. `None`: all.
    pub path: Option<PathPattern>,
    pub action: Action,
}

/// What a session may reach. The default denies everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    /// The user's rules, in the order of the file. The first one that matches decides, before any preset.
    pub rules: Vec<Rule>,
    pub presets: Vec<Preset>,
}

impl Policy {
    /// Whether the resolver answers `host`: true if some request to it could be allowed or asked about.
    ///
    /// This only spares the agent connections that would fail anyway. The proxy decides on every request again and does
    /// not rely on the resolver.
    pub fn resolves(&self, host: &HostName) -> bool {
        for rule in self.rules.iter().filter(|rule| rule.host.matches(host)) {
            match rule.action {
                Action::Allow | Action::Ask => return true,
                // Denies the whole host, so what comes after it does not matter.
                Action::Deny if rule.methods.is_none() && rule.path.is_none() => return false,
                Action::Deny => {}
            }
        }
        self.mode != Mode::Deny
            || self
                .presets
                .iter()
                .any(|preset| preset.hosts().contains(&host.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves() {
        let rules = r#"
            [network]
            presets = ["npm", "github-read"]
            [[network.rule]]
            host = "api.github.com"
            action = "deny"
            [[network.rule]]
            host = "github.com"
            methods = ["POST"]
            action = "deny"
            [[network.rule]]
            host = "secret.docs.example.com"
            action = "deny"
            [[network.rule]]
            host = "*.docs.example.com"
            action = "allow"
            [[network.rule]]
            host = "api.stripe.com"
            methods = ["GET"]
            action = "ask"
            [[network.rule]]
            host = "upload.example.com"
            path = "/private/**"
            action = "deny"
        "#;
        let deny = Policy::from_toml(rules, Mode::Deny).expect("valid policy");
        let ask = Policy {
            mode: Mode::Ask,
            ..deny.clone()
        };
        let allow = Policy {
            mode: Mode::Allow,
            ..deny.clone()
        };
        for (host, in_deny, otherwise) in [
            ("registry.npmjs.org", true, true),
            ("codeload.github.com", true, true),
            ("api.github.com", false, false), // a rule denies all of it, before the preset
            ("github.com", true, true),       // a rule denies only a part
            ("www.docs.example.com", true, true),
            ("secret.docs.example.com", false, false), // the first rule that matches decides
            ("docs.example.com", false, true),
            ("api.stripe.com", true, true),
            ("upload.example.com", false, true),
            ("registry.npmjs.org.evil.net", false, true),
            ("evil.net", false, true),
        ] {
            let name = HostName::parse(host).expect(host);
            assert_eq!(deny.resolves(&name), in_deny, "deny: {host}");
            assert_eq!(ask.resolves(&name), otherwise, "ask: {host}");
            assert_eq!(allow.resolves(&name), otherwise, "allow: {host}");
            assert!(!Policy::default().resolves(&name), "empty policy: {host}");
        }
    }
}
