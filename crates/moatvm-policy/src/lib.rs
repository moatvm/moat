//! The policy of a session: what the agent may reach. The resolver and the proxy decide by the same [`Policy`].
//!
//! The format and the order in which rules apply are in `docs/policy.md`.

mod file;
mod host;
mod path;
mod preset;
mod remember;
mod request;
mod terms;
mod upload;

pub use file::{AgentVersions, Error, MAX_OUTPUTS, Outputs, Setup, is_agent_version, is_user, output_path};
pub use host::{HostName, HostPattern};
pub use path::PathPattern;
pub use preset::Preset;
pub use remember::with_rule;
pub use request::{Request, RequestPath};
pub use terms::{Effect, Item, Term};
pub use upload::{Limit, Size, Uploads};

use std::fmt;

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
    /// Whether an `allow` also holds for unencrypted HTTP. The other actions always do.
    pub http: bool,
    pub action: Action,
    /// How much may leave because of this rule in a session, if not the default.
    pub upload: Option<Limit>,
}

impl Rule {
    fn matches(&self, request: &Request<'_>) -> bool {
        self.host.matches(request.host)
            && self
                .methods
                .as_ref()
                .is_none_or(|methods| methods.iter().any(|method| method == request.method))
            && self.path.as_ref().is_none_or(|path| path.matches(request.path))
            && (request.encrypted || self.http || self.action != Action::Allow)
    }
}

/// What the policy says about a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow(Grant),
    Ask(Source),
    Deny(Source),
}

/// The terms on which a request is allowed. The proxy has to enforce them, because the policy sees neither headers nor
/// the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub by: Source,
    pub credentials: Credentials,
    pub body: Body,
    /// Headers to set, with names in lower case. What the guest has sent in them does not count.
    pub headers: &'static [(&'static str, &'static str)],
    /// Whether to send the path as [`RequestPath::encode`] spells it, and not as the guest did.
    pub respell_path: bool,
}

impl Grant {
    /// For what the user has allowed: the request goes as it is.
    pub const fn as_sent(by: Source) -> Self {
        Self {
            by,
            credentials: Credentials::Untouched,
            body: Body::Any,
            headers: &[],
            respell_path: false,
        }
    }
}

/// What to do with credentials in the headers of an allowed request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Credentials {
    /// Only placeholders, which the proxy replaces. Everything else would be somebody else's account.
    Sealed,
    /// They go through as they are.
    Untouched,
}

/// What an allowed request may carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    /// Nothing.
    None,
    Any,
    /// A request to the Messages API that does not make Anthropic's servers contact somebody else.
    AnthropicMessages,
    /// A request to the Responses API that does not make OpenAI's servers contact somebody else.
    OpenAiResponses,
}

/// What decided about a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// The user's rule with this index.
    Rule(usize),
    Preset(Preset),
    /// Nothing is about it, so the mode applies.
    Mode,
}

impl fmt::Display for Source {
    /// For the agent and the log; rules are counted from 1.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule(index) => write!(f, "rule {}", index + 1),
            Self::Preset(preset) => write!(f, "preset {preset}, which {}", preset.summary()),
            Self::Mode => f.write_str("the mode, because no rule and no preset is about this request"),
        }
    }
}

/// What a session may reach. The default denies everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    /// The user's rules, in the order of the file. The first one that matches decides, before any preset.
    pub rules: Vec<Rule>,
    pub presets: Vec<Preset>,
    pub uploads: Uploads,
}

impl Policy {
    /// Decides about a request: the first rule that matches, then the presets together, then the mode.
    pub fn decide(&self, request: &Request<'_>) -> Decision {
        if let Some(index) = self.rules.iter().position(|rule| rule.matches(request)) {
            let by = Source::Rule(index);
            return match self.rules[index].action {
                Action::Allow => Decision::Allow(Grant::as_sent(by)),
                Action::Ask => Decision::Ask(by),
                Action::Deny => Decision::Deny(by),
            };
        }
        let mut covered_by = None;
        for &preset in &self.presets {
            if let Some((credentials, body)) = preset.allows(request) {
                return Decision::Allow(Grant {
                    by: Source::Preset(preset),
                    credentials,
                    body,
                    headers: preset.headers(),
                    respell_path: preset.respells_path(),
                });
            }
            if preset.covers(request) {
                covered_by.get_or_insert(preset);
            }
        }
        match (covered_by, self.mode) {
            (Some(preset), _) => Decision::Deny(Source::Preset(preset)),
            (None, Mode::Deny) => Decision::Deny(Source::Mode),
            (None, Mode::Ask) => Decision::Ask(Source::Mode),
            (None, Mode::Allow) => Decision::Allow(Grant::as_sent(Source::Mode)),
        }
    }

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
    fn decides_in_order() {
        let policy = Policy::from_toml(
            r#"
            [network]
            presets = ["npm", "github-read"]
            [[network.rule]]
            host = "api.github.com"
            path = "/user/**"
            action = "deny"
            [[network.rule]]
            host = "registry.npmjs.org"
            methods = ["PUT"]
            path = "/@moatvm/*"
            action = "ask"
            [[network.rule]]
            host = "deb.debian.org"
            methods = ["GET"]
            http = true
            action = "allow"
            [[network.rule]]
            host = "api.example.com"
            path = "/admin/**"
            action = "deny"
            [[network.rule]]
            host = "api.example.com"
            action = "allow"
            "#,
            Mode::Deny,
        )
        .expect("valid policy");
        let decide = |policy: &Policy, request: &str| {
            let (method, url) = request.split_once(' ').expect("method and URL");
            let (scheme, rest) = url.split_once("://").expect("scheme");
            let (host, path) = rest.split_at(rest.find('/').expect("path"));
            match policy.decide(&Request {
                host: &HostName::parse(host).expect(host),
                encrypted: scheme == "https",
                method,
                path: &RequestPath::parse(path).expect(path),
                query: None,
            }) {
                Decision::Allow(grant) => format!("allow {:?}", grant.by),
                Decision::Ask(by) => format!("ask {by:?}"),
                Decision::Deny(by) => format!("deny {by:?}"),
            }
        };
        for (request, want) in [
            ("GET https://api.github.com/user/emails", "deny Rule(0)"),
            ("GET https://api.github.com//user%2femails", "deny Rule(0)"),
            ("GET https://api.github.com/repos/o/r", "allow Preset(GithubRead)"),
            ("PUT https://registry.npmjs.org/@moatvm%2fcli", "ask Rule(1)"),
            ("PUT https://registry.npmjs.org/react", "deny Preset(Npm)"),
            ("GET https://registry.npmjs.org/react", "allow Preset(Npm)"),
            ("GET http://registry.npmjs.org/react", "deny Preset(Npm)"),
            ("GET http://deb.debian.org/debian", "allow Rule(2)"),
            ("GET https://deb.debian.org/debian", "allow Rule(2)"),
            ("POST http://deb.debian.org/debian", "deny Mode"),
            ("POST https://api.example.com/v1", "allow Rule(4)"),
            ("POST http://api.example.com/v1", "deny Mode"),
            ("POST https://api.example.com/admin/x", "deny Rule(3)"),
            ("POST http://api.example.com/admin/x", "deny Rule(3)"),
            ("GET https://evil.example/", "deny Mode"),
        ] {
            assert_eq!(decide(&policy, request), want, "{request}");
        }
        let ask = Policy {
            mode: Mode::Ask,
            ..policy.clone()
        };
        let allow = Policy {
            mode: Mode::Allow,
            ..policy
        };
        for (request, in_ask, in_allow) in [
            ("GET https://evil.example/", "ask Mode", "allow Mode"),
            ("GET http://evil.example/", "ask Mode", "allow Mode"),
            // The mode does not reach into what a preset or a rule is about.
            (
                "PUT https://registry.npmjs.org/react",
                "deny Preset(Npm)",
                "deny Preset(Npm)",
            ),
            ("POST https://api.example.com/admin/x", "deny Rule(3)", "deny Rule(3)"),
        ] {
            assert_eq!(decide(&ask, request), in_ask, "{request}");
            assert_eq!(decide(&allow, request), in_allow, "{request}");
        }
    }

    /// Go's module mirror must not fetch from a server the agent names. A rule of the user's is about the whole request.
    #[test]
    fn a_preset_sets_headers_and_a_rule_does_not() {
        let policy = Policy::from_toml(
            r#"
            [network]
            presets = ["npm", "go", "pypi"]
            [[network.rule]]
            host = "sum.golang.org"
            action = "allow"
            "#,
            Mode::Deny,
        )
        .expect("valid policy");
        for (host, want) in [
            ("proxy.golang.org", &[("disable-module-fetch", "true")][..]),
            ("sum.golang.org", &[]),
            ("files.pythonhosted.org", &[("user-agent", "moat")]),
            ("registry.npmjs.org", &[]),
        ] {
            let decision = policy.decide(&Request {
                host: &HostName::parse(host).expect(host),
                encrypted: true,
                method: "GET",
                path: &RequestPath::parse("/a").expect("path"),
                query: None,
            });
            let Decision::Allow(grant) = decision else {
                panic!("{host}: {decision:?}");
            };
            assert_eq!(grant.headers, want, "{host}");
            assert_eq!(grant.respell_path, host == "files.pythonhosted.org", "{host}");
        }
    }

    /// Where a registry only takes uploads, not even the mode allows anything.
    #[test]
    fn publishing_is_denied_in_every_mode() {
        let presets = Preset::ALL
            .into_iter()
            .filter(|preset| *preset != Preset::Anthropic)
            .collect();
        for mode in [Mode::Deny, Mode::Ask, Mode::Allow] {
            let policy = Policy {
                mode,
                rules: Vec::new(),
                presets: Vec::clone(&presets),
                uploads: Uploads::default(),
            };
            for (method, host, path) in [
                ("PUT", "registry.npmjs.org", "/a"),
                ("POST", "upload.pypi.org", "/legacy/"),
                ("PUT", "crates.io", "/api/v1/crates/new"),
                ("POST", "central.sonatype.com", "/api/v1/publisher/upload"),
                ("PUT", "ossrh-staging-api.central.sonatype.com", "/service/local/a"),
                ("POST", "uploads.github.com", "/repos/o/r/releases/1/assets"),
            ] {
                let decision = policy.decide(&Request {
                    host: &HostName::parse(host).expect(host),
                    encrypted: true,
                    method,
                    path: &RequestPath::parse(path).expect(path),
                    query: None,
                });
                assert!(
                    matches!(decision, Decision::Deny(Source::Preset(_))),
                    "{mode:?} {host}: {decision:?}"
                );
            }
        }
    }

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
