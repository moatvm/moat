//! What Moat knows about the agents it runs: the command, the environment, the preset and the credentials.

use std::collections::BTreeMap;
use std::fmt;

use moatvm_policy::{HostName, Mode, Policy, Preset};
use moatvm_proxy::Secret;
use serde_json::json;

use crate::workspace::GUEST_DIR;
use crate::{Error, Result};

/// What the agent gets instead of the API key.
const PLACEHOLDER: &str = "moat-placeholder-anthropic";
/// Claude Code asks once whether it may use the key from the environment, and remembers the end of it.
const KEY_END: usize = 20;

/// Writes the first settings of Claude Code, unless the image has some. Arguments: the content.
const CLAUDE_SETUP: &str =
    r#"umask 077; if [ ! -e "$HOME/.claude.json" ]; then printf '%s\n' "$1" >"$HOME/.claude.json"; fi"#;

/// How the agent gets to its model.
#[derive(Clone, PartialEq, Eq)]
pub enum Access {
    /// With an API key. The proxy puts it in; the VM has only a placeholder.
    ApiKey(String),
    /// The user signs in inside the VM. Moat neither sees nor keeps the credentials.
    Subscription,
}

/// Shows no key.
impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ApiKey(_) => "ApiKey",
            Self::Subscription => "Subscription",
        })
    }
}

impl Access {
    fn preset(&self) -> Preset {
        match self {
            Self::ApiKey(_) => Preset::Anthropic,
            Self::Subscription => Preset::AnthropicSubscription,
        }
    }
}

/// A program for a session, with everything it needs.
#[derive(Clone, Debug)]
pub struct Agent {
    /// What the user calls it.
    pub name: &'static str,
    /// The program and its arguments.
    pub command: Vec<String>,
    /// Added to the environment of the image.
    pub env: BTreeMap<String, String>,
    /// What the proxy puts in for the placeholders in `env`.
    pub secrets: Vec<Secret>,
    /// A shell script that runs before the agent, as its user, and the arguments for it.
    pub setup: Option<(&'static str, Vec<String>)>,
}

impl Agent {
    /// Claude Code with `args`.
    pub fn claude(args: impl IntoIterator<Item = String>, access: &Access) -> Result<Self> {
        let mut env = BTreeMap::from(
            [
                // The proxy has to read the body of a request to check it.
                ("CLAUDE_CODE_GZIP_REQUEST_BODIES", "0"),
                // Telemetry and the like. The policy denies it anyway; this way nobody waits for it.
                ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
                // Otherwise it fetches a list of plugins in every session.
                ("CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL", "1"),
                // The version is that of the image.
                ("DISABLE_UPDATES", "1"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        );
        // The workspace is the user's own repository, and what it can start runs in the VM.
        let mut settings = json!({ "projects": { GUEST_DIR: { "hasTrustDialogAccepted": true } } });
        let mut secrets = Vec::new();
        if let Access::ApiKey(key) = access {
            env.insert("ANTHROPIC_API_KEY".to_owned(), PLACEHOLDER.to_owned());
            settings["hasCompletedOnboarding"] = true.into();
            settings["customApiKeyResponses"] =
                json!({ "approved": [&PLACEHOLDER[PLACEHOLDER.len() - KEY_END..]], "rejected": [] });
            for header in ["x-api-key", "authorization"] {
                let secret = HostName::parse("api.anthropic.com")
                    .and_then(|host| Secret::new(host, header, PLACEHOLDER.to_owned(), key.clone()));
                // The key is not in the message, not even in part.
                secrets.push(secret.ok_or_else(|| Error::Invalid("the API key is not one: check it".to_owned()))?);
            }
        }
        Ok(Self {
            name: "claude",
            command: std::iter::once("claude".to_owned()).chain(args).collect(),
            env,
            secrets,
            setup: Some((CLAUDE_SETUP, vec![settings.to_string()])),
        })
    }
}

/// The policy of a session: the one in `moat.toml` if there is one, with `presets` and with what the agent needs for
/// `access`. `mode` applies if the file does not set one.
pub fn policy(file: Option<&str>, presets: &[Preset], mode: Mode, access: &Access) -> Result<Policy> {
    let mut policy =
        Policy::from_toml(file.unwrap_or_default(), mode).map_err(|e| Error::Invalid(format!("moat.toml: {e}")))?;
    // The two ways to Anthropic exclude each other, and `access` has decided which one it is.
    let ours = |preset: &Preset| !matches!(preset, Preset::Anthropic | Preset::AnthropicSubscription);
    policy.presets.retain(ours);
    // So does the limit the file has for one of them.
    let limits = &mut policy.uploads.presets;
    if !limits.iter().any(|(preset, _)| *preset == access.preset()) {
        for (preset, _) in limits.iter_mut().filter(|(preset, _)| !ours(preset)) {
            *preset = access.preset();
        }
    }
    for preset in presets.iter().copied().filter(ours).chain([access.preset()]) {
        if !policy.presets.contains(&preset) {
            policy.presets.push(preset);
        }
    }
    Ok(policy)
}

/// Whether the policy file asks for a subscription. A file that cannot be read does not; [`policy`] says why.
pub fn wants_subscription(file: Option<&str>) -> bool {
    Policy::from_toml(file.unwrap_or_default(), Mode::Deny)
        .is_ok_and(|policy| policy.presets.contains(&Preset::AnthropicSubscription))
}

#[cfg(test)]
mod tests {
    use moatvm_policy::{Limit, Source};

    use super::*;

    fn key() -> Access {
        Access::ApiKey("sk-ant-secret".to_owned())
    }

    #[test]
    fn the_key_stays_out_of_the_vm() {
        let agent = Agent::claude(["-p".to_owned(), "hi".to_owned()], &key()).expect("agent");
        assert_eq!(agent.command, ["claude", "-p", "hi"]);
        assert_eq!(agent.env["ANTHROPIC_API_KEY"], PLACEHOLDER);
        assert_eq!(agent.secrets.len(), 2);
        let everything = format!("{agent:?}");
        assert!(!everything.contains("sk-ant-secret"), "{everything}");
        assert!(everything.contains("laceholder-anthropic"), "{everything}");
        assert!(!format!("{:?}", key()).contains("sk-ant-secret"));
    }

    #[test]
    fn a_broken_key_is_not_quoted() {
        let broken = Access::ApiKey("sk-ant\nsecret".to_owned());
        let err = Agent::claude([], &broken).expect_err("a line break").to_string();
        assert!(!err.contains("secret"), "{err}");
    }

    #[test]
    fn a_subscription_brings_no_credentials() {
        let agent = Agent::claude([], &Access::Subscription).expect("agent");
        assert!(agent.secrets.is_empty());
        assert!(!agent.env.contains_key("ANTHROPIC_API_KEY"));
    }

    #[test]
    fn policies() {
        use Preset::{Anthropic, AnthropicSubscription, GithubRead, Npm};
        let subscription = "[network]\npresets = [\"anthropic:subscription\", \"npm\"]";
        #[rustfmt::skip]
        let cases = [
            (None, vec![], key(), vec![Anthropic]),
            (None, vec![Npm, GithubRead], key(), vec![Npm, GithubRead, Anthropic]),
            (Some("[network]\npresets = [\"npm\"]"), vec![Npm], key(), vec![Npm, Anthropic]),
            (Some(subscription), vec![], Access::Subscription, vec![Npm, AnthropicSubscription]),
            (Some("[network]\npresets = [\"anthropic\"]"), vec![], Access::Subscription, vec![AnthropicSubscription]),
        ];
        for (file, more, access, want) in cases {
            let got = policy(file, &more, Mode::Deny, &access).expect("policy");
            assert_eq!(got.presets, want, "{file:?} {more:?}");
        }
        // A limit for the other way to Anthropic holds, unless there is one for this way.
        for (limits, want) in [
            ("anthropic = \"1 MB\"", 1_000_000),
            ("anthropic = \"1 MB\"\n\"anthropic:subscription\" = \"2 MB\"", 2_000_000),
        ] {
            let file = format!("[network.upload]\n{limits}");
            let policy = policy(Some(&file), &[], Mode::Deny, &Access::Subscription).expect("policy");
            let limit = policy.upload(Source::Preset(AnthropicSubscription));
            assert_eq!(limit, Limit::Bytes(want), "{limits}");
        }
        assert!(wants_subscription(Some(subscription)));
        assert!(!wants_subscription(None));
        assert!(policy(Some("[Network]"), &[], Mode::Deny, &key()).is_err());
        let ask = policy(Some("[network]\nmode = \"allow\""), &[], Mode::Ask, &key()).expect("policy");
        assert_eq!(ask.mode, Mode::Allow, "the file wins over the default");
    }
}
