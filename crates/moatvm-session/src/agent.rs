//! What Moat knows about the agents it runs: the command, the environment, the preset and the credentials. The design is
//! in `docs/agents.md`.

pub(crate) mod secret;
pub mod setup;
pub mod sign_ins;

use std::collections::BTreeMap;
use std::fmt;

use moatvm_policy::{Action, HostName, HostPattern, Mode, PathPattern, Policy, Preset, Rule};
use moatvm_proto::printable;
use moatvm_proxy::Secret;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::agent::setup::Install;
use crate::workspace::GUEST_DIR;
use crate::{Error, Result};

/// Claude Code asks once whether it may use the key from the environment, and remembers the end of it.
const KEY_END: usize = 20;

/// Writes the first settings of Claude Code, unless the image has some. Arguments: the content.
const CLAUDE_SETTINGS: &str =
    r#"umask 077; if [ ! -e "$HOME/.claude.json" ]; then printf '%s\n' "$1" >"$HOME/.claude.json"; fi"#;

/// The settings of Codex for the whole system. Those of the user in the image and the arguments win over them.
const CODEX_SETTINGS: &str = "/etc/codex/config.toml";
/// What wins over those.
const CODEX_REQUIREMENTS: &str = "/etc/codex/requirements.toml";
/// With full access Codex searches the web live, whatever its settings say. The proxy refuses the whole request then.
const CODEX_REQUIRED: &str = "# Written by Moat for this session.\nallowed_web_search_modes = [\"cached\"]\n";

/// A shell, a better one if there is one.
pub(crate) const SHELL: [&str; 4] = [
    "sh",
    "-c",
    r#"if command -v bash >/dev/null; then exec bash "$@"; else exec sh "$@"; fi"#,
    "sh",
];

/// Where APIs expect a key. `authorization` takes it alone and as a bearer token.
const KEY_HEADERS: [&str; 4] = ["authorization", "x-api-key", "api-key", "x-goog-api-key"];
/// How the tokens of a Claude subscription begin, for example those of `claude setup-token`.
const SUBSCRIPTION_TOKENS: [&str; 2] = ["sk-ant-oat", "sk-ant-ort"];
/// Where only the tokens of subscriptions are of use.
const SUBSCRIPTION_HOSTS: [&str; 5] = [
    "auth.openai.com",
    "chatgpt.com",
    "claude.ai",
    "claude.com",
    "platform.claude.com",
];

/// Who runs the model of an agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Provider {
    Anthropic,
    OpenAi,
}

impl Provider {
    pub(crate) const ALL: [Self; 2] = [Self::Anthropic, Self::OpenAi];

    /// The variable with the API key.
    pub const fn key_variable(self) -> &'static str {
        match self {
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::OpenAi => "OPENAI_API_KEY",
        }
    }

    /// Where its agent writes down that the user has signed in, for a shell. Codex does it there because of
    /// [`codex_settings`].
    pub(crate) const fn sign_in_file(self) -> &'static str {
        match self {
            Self::Anthropic => r#""${CLAUDE_CONFIG_DIR:-$HOME/.claude}/.credentials.json""#,
            Self::OpenAi => r#""${CODEX_HOME:-$HOME/.codex}/auth.json""#,
        }
    }

    /// With an API key, and with a subscription. The two exclude each other.
    const fn presets(self) -> [Preset; 2] {
        match self {
            Self::Anthropic => [Preset::Anthropic, Preset::AnthropicSubscription],
            Self::OpenAi => [Preset::OpenAi, Preset::OpenAiSubscription],
        }
    }

    fn preset(self, access: &Access) -> Preset {
        let [key, subscription] = self.presets();
        match access {
            Access::ApiKey(_) => key,
            Access::Subscription => subscription,
        }
    }

    /// Whether these presets, or if they do not say it the policy file, ask for a subscription. A file that cannot be
    /// read does not; [`policy`] says why.
    pub fn wants_subscription(self, file: Option<&str>, presets: &[Preset]) -> bool {
        let [key, subscription] = self.presets();
        if presets.contains(&key) || presets.contains(&subscription) {
            return presets.contains(&subscription);
        }
        Policy::from_toml(file.unwrap_or_default(), Mode::Deny)
            .is_ok_and(|policy| policy.presets.contains(&subscription))
    }

    /// Those whose credentials `policy` lets through without a look, because the user signs in inside the VM.
    pub fn with_a_subscription(policy: &Policy) -> impl Iterator<Item = Self> {
        Self::ALL
            .into_iter()
            .filter(|provider| policy.presets.contains(&provider.presets()[1]))
    }

    /// What an agent asks for by itself and cannot be told not to.
    fn unwanted(self) -> Option<Rule> {
        match self {
            Self::Anthropic => None,
            // The tip of the day of Codex.
            Self::OpenAi => Some(Rule {
                host: HostPattern::parse("raw.githubusercontent.com")?,
                methods: None,
                path: Some(PathPattern::parse("/openai/codex/main/announcement_tip.toml")?),
                http: false,
                action: Action::Deny,
                upload: None,
            }),
        }
    }
}

/// The company, for the user.
impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Anthropic => "Anthropic",
            Self::OpenAi => "OpenAI",
        })
    }
}

/// How the agent gets to its model.
#[derive(Clone, PartialEq, Eq)]
pub enum Access {
    /// With an API key. The proxy puts it in; the VM has only a placeholder.
    ApiKey(String),
    /// The user signs in inside the VM. Moat never sees the credentials ([`crate::agent::sign_ins`]).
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

/// A program for a session, with everything it needs.
#[derive(Clone, Debug)]
pub struct Agent {
    /// What the user calls it.
    pub name: String,
    /// The program and its arguments.
    pub command: Vec<String>,
    /// Added to the environment of the image.
    pub env: BTreeMap<String, String>,
    /// What the proxy puts in for the placeholders in `env`.
    pub secrets: Vec<Secret>,
    /// Files that everybody in the VM can read: the path and the content. They replace those of the image.
    pub files: Vec<(&'static str, String)>,
    /// The same, but the image keeps its own.
    pub defaults: Vec<(&'static str, String)>,
    /// A shell script that writes the first settings of the agent, as its user, and the arguments for it.
    pub settings: Option<(&'static str, Vec<String>)>,
    /// How the agent gets into the VM if the image does not have it.
    pub install: Option<Install>,
}

impl Agent {
    /// Any program, about which Moat knows nothing.
    pub fn command(command: Vec<String>) -> Self {
        let program = command.first().map_or("", |program| program.as_str());
        let name = program.rsplit('/').next().unwrap_or_default();
        Self {
            name: printable(name),
            command,
            env: BTreeMap::new(),
            secrets: Vec::new(),
            files: Vec::new(),
            defaults: Vec::new(),
            settings: None,
            install: None,
        }
    }

    /// A shell with `args`.
    pub fn shell(args: impl IntoIterator<Item = String>) -> Self {
        Self {
            name: "shell".to_owned(),
            ..Self::command(SHELL.map(str::to_owned).into_iter().chain(args).collect())
        }
    }

    /// Claude Code with `args`.
    pub fn claude(args: impl IntoIterator<Item = String>, access: &Access) -> Result<Self> {
        let mut agent = Self::command(std::iter::once("claude".to_owned()).chain(args).collect());
        agent.env = [
            // The proxy has to read the body of a request to check it.
            ("CLAUDE_CODE_GZIP_REQUEST_BODIES", "0"),
            // Telemetry and the like. The policy denies it anyway; this way nobody waits for it.
            ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
            // Otherwise it fetches a list of plugins in every session.
            ("CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL", "1"),
            // The version is that of the image, or the one that was installed just now.
            ("DISABLE_UPDATES", "1"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .into();
        // The workspace is the user's own repository, and what it can start runs in the VM.
        let mut settings = json!({ "projects": { GUEST_DIR: { "hasTrustDialogAccepted": true } } });
        if let Access::ApiKey(key) = access {
            let placeholder = agent.add_key(
                Provider::Anthropic,
                "api.anthropic.com",
                &["x-api-key", "authorization"],
                key,
            )?;
            settings["hasCompletedOnboarding"] = true.into();
            settings["customApiKeyResponses"] =
                json!({ "approved": [&placeholder[placeholder.len() - KEY_END..]], "rejected": [] });
        }
        agent.settings = Some((CLAUDE_SETTINGS, vec![settings.to_string()]));
        agent.install = Some(Install::CLAUDE);
        Ok(agent)
    }

    /// Codex with `args`.
    pub fn codex(args: impl IntoIterator<Item = String>, access: &Access) -> Result<Self> {
        let mut agent = Self::command(std::iter::once("codex".to_owned()).chain(args).collect());
        if let Access::ApiKey(key) = access {
            agent.add_key(Provider::OpenAi, "api.openai.com", &["authorization"], key)?;
        }
        agent.files = vec![(CODEX_SETTINGS, codex_settings(access))];
        // An organization can have limits of its own there, which nobody should lose without knowing it.
        agent.defaults = vec![(CODEX_REQUIREMENTS, CODEX_REQUIRED.to_owned())];
        agent.install = Some(Install::CODEX);
        Ok(agent)
    }

    /// Puts a placeholder for the API key into the environment, and returns it.
    fn add_key(&mut self, provider: Provider, host: &str, headers: &[&str], key: &str) -> Result<String> {
        let name = provider.key_variable();
        let placeholder = format!("moat-placeholder-{}", provider.presets()[0]);
        for header in headers {
            let secret =
                HostName::parse(host).and_then(|host| Secret::new(host, header, placeholder.clone(), key.to_owned()));
            // The key is not in the message, not even in part.
            self.secrets
                .push(secret.ok_or_else(|| Error::Invalid(format!("{name} is not a key: check it")))?);
        }
        self.env.insert(name.to_owned(), placeholder.clone());
        Ok(placeholder)
    }

    /// Gives the program a placeholder as the variable `name`. The proxy puts `value` in for it in requests to `host`: in
    /// the header `header`, or without one wherever APIs expect a key.
    pub fn add_secret(&mut self, name: &str, host: &HostName, header: Option<&str>, value: &str) -> Result<()> {
        let invalid = |why: &str| Err(Error::Invalid(format!("--secret {name}: {why}")));
        if self.env.contains_key(name) {
            return invalid("Moat sets this variable itself, or it is there twice");
        }
        if is_subscription_token(value) || SUBSCRIPTION_HOSTS.contains(&host.as_str()) {
            return invalid("Moat does not take the tokens of subscriptions. Sign in inside the VM instead");
        }
        // The name as it is: two secrets, or one and the key of the agent, must not have the same placeholder.
        let placeholder = format!("moat-placeholder-secret-{name}");
        let headers = header.as_ref().map_or(&KEY_HEADERS[..], std::slice::from_ref);
        for header in headers {
            match Secret::new(host.clone(), header, placeholder.clone(), value.to_owned()) {
                Some(secret) => self.secrets.push(secret),
                // Without the value, also in part.
                None => return invalid("the value cannot be in a header, or the header has no valid name"),
            }
        }
        self.env.insert(name.to_owned(), placeholder);
        Ok(())
    }
}

/// Whether this is the token of a Claude subscription, alone or after a word such as `Bearer`. Moat never handles those:
/// the proxy would hold it and put it in.
pub fn is_subscription_token(value: &str) -> bool {
    value
        .split_whitespace()
        .any(|word| SUBSCRIPTION_TOKENS.iter().any(|start| word.starts_with(start)))
}

/// What Codex needs behind the proxy (docs/agents.md): no WebSockets and no compression, because the proxy could not
/// check what is sent, and nothing that the policy denies anyway. The VM is the sandbox.
fn codex_settings(access: &Access) -> String {
    // The provider that is built in cannot be changed.
    let provider = match access {
        Access::ApiKey(_) => format!(
            "base_url = \"https://api.openai.com/v1\"\nenv_key = \"{}\"",
            Provider::OpenAi.key_variable()
        ),
        Access::Subscription => {
            "base_url = \"https://chatgpt.com/backend-api/codex\"\nrequires_openai_auth = true".to_owned()
        }
    };
    format!(
        r#"# Written by Moat for this session.
model_provider = "moat"
sandbox_mode = "danger-full-access"
check_for_update_on_startup = false
cli_auth_credentials_store = "file"

[model_providers.moat]
name = "OpenAI"
{provider}
wire_api = "responses"
supports_websockets = false

[features]
apps = false
enable_request_compression = false
plugins = false
remote_plugin = false
statsig_gates = false

[analytics]
enabled = false

[tui]
show_tooltips = false

[projects."{GUEST_DIR}"]
trust_level = "trusted"
"#
    )
}

/// The policy of a session: the one in `moat.toml` if there is one, with `presets`, with everything at the hosts in
/// `allowed`, and with what the agent needs for its model. `mode` applies if the file does not set one.
///
/// A preset in the file gives way to one that excludes it, and that of another provider to the agent's. Nothing at its
/// hosts is allowed then, in any mode: without the preset the mode `allow` would open all of them.
pub fn policy(
    file: Option<&str>,
    presets: &[Preset],
    allowed: &[HostPattern],
    mode: Mode,
    model: Option<(Provider, &Access)>,
) -> Result<Policy> {
    let mut policy =
        Policy::from_toml(file.unwrap_or_default(), mode).map_err(|e| Error::Invalid(format!("moat.toml: {e}")))?;
    if let Some((one, other)) = Preset::conflict(presets) {
        return Err(Error::Invalid(format!(
            "--policy: use either {one} or {other}, not both"
        )));
    }
    let of_the_file = policy.presets.clone();
    let mut presets = presets.to_vec();
    if let Some((provider, access)) = model {
        // The file is for everybody who works in the repository. The API of another provider is only a way out.
        let of_a_model = |preset: &Preset| Provider::ALL.iter().any(|other| other.presets().contains(preset));
        policy.presets.retain(|preset| !of_a_model(preset));
        // The two ways to one provider exclude each other, and `access` has decided which one it is.
        presets.retain(|preset| !provider.presets().contains(preset));
        presets.push(provider.preset(access));
    }
    for preset in presets {
        policy.presets.retain(|other| preset.excludes() != Some(*other));
        if !policy.presets.contains(&preset) {
            policy.presets.push(preset);
        }
    }
    // The limit the file has for one way to a provider holds for the other one as well, if that has none.
    for index in 0..policy.uploads.presets.len() {
        let used = policy.uploads.presets[index].0.excludes();
        if let Some(used) = used.filter(|used| policy.presets.contains(used))
            && !policy.uploads.presets.iter().any(|(preset, _)| *preset == used)
        {
            policy.uploads.presets[index].0 = used;
        }
    }
    // After the rules of the file, so that a `deny` there stays one.
    policy.rules.extend(allowed.iter().map(|host| Rule {
        host: host.clone(),
        methods: None,
        path: None,
        http: false,
        action: Action::Allow,
        upload: None,
    }));
    policy.rules.extend(model.and_then(|(provider, _)| provider.unwanted()));
    let is_open = |host: &&str| policy.presets.iter().any(|preset| preset.hosts().contains(host));
    let closed: Vec<_> = of_the_file
        .iter()
        .filter(|preset| !policy.presets.contains(preset))
        .flat_map(|preset| preset.hosts())
        .filter(|host| !is_open(host))
        .filter_map(|host| HostPattern::parse(host))
        .collect();
    policy.rules.extend(closed.into_iter().map(|host| Rule {
        host,
        methods: None,
        path: None,
        http: false,
        action: Action::Deny,
        upload: None,
    }));
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use moatvm_policy::{Limit, Source};

    use super::*;

    const PLACEHOLDER: &str = "moat-placeholder-anthropic";

    fn key() -> Access {
        Access::ApiKey("sk-ant-secret".to_owned())
    }

    #[test]
    fn the_key_stays_out_of_the_vm() {
        let args = || ["-p".to_owned(), "hi".to_owned()];
        let claude = Agent::claude(args(), &key()).expect("agent");
        let codex = Agent::codex(args(), &key()).expect("agent");
        for (agent, name, variable, placeholder, secrets) in [
            (&claude, "claude", "ANTHROPIC_API_KEY", PLACEHOLDER, 2),
            (&codex, "codex", "OPENAI_API_KEY", "moat-placeholder-openai", 1),
        ] {
            assert_eq!(agent.name, name);
            assert_eq!(agent.command, [name, "-p", "hi"]);
            assert_eq!(agent.install.as_ref().map(|install| install.program), Some(name));
            assert_eq!(agent.env[variable], placeholder);
            assert_eq!(agent.secrets.len(), secrets);
            assert!(!format!("{agent:?}").contains("sk-ant-secret"), "{agent:?}");
        }
        // The end of the placeholder is among the answers for the first start.
        let (_, args) = claude.settings.expect("settings");
        assert!(args[0].contains(r#""laceholder-anthropic""#), "{args:?}");
        assert!(!format!("{:?}", key()).contains("sk-ant-secret"));
    }

    #[test]
    fn a_broken_key_is_not_quoted() {
        let broken = Access::ApiKey("sk-ant\nsecret".to_owned());
        for agent in [Agent::claude([], &broken), Agent::codex([], &broken)] {
            let err = agent.expect_err("a line break").to_string();
            assert!(!err.contains("secret"), "{err}");
        }
    }

    #[test]
    fn a_subscription_brings_no_credentials() {
        for agent in [
            Agent::claude([], &Access::Subscription),
            Agent::codex([], &Access::Subscription),
        ] {
            let agent = agent.expect("agent");
            assert!(agent.secrets.is_empty());
            assert!(!agent.env.keys().any(|name| name.ends_with("_API_KEY")));
        }
    }

    #[test]
    fn commands_have_the_name_of_their_program() {
        for (command, name) in [
            (vec!["/opt/bin/vibe", "--yes"], "vibe"),
            (vec!["npm"], "npm"),
            (vec![], ""),
        ] {
            let agent = Agent::command(command.into_iter().map(str::to_owned).collect());
            assert_eq!(agent.name, name);
            assert_eq!(agent.install, None);
        }
        let shell = Agent::shell(["-c".to_owned(), "true".to_owned()]);
        assert_eq!(
            (shell.name.as_str(), &shell.command[3..]),
            ("shell", &["sh", "-c", "true"].map(str::to_owned)[..])
        );
    }

    #[test]
    fn secrets_of_other_programs() {
        let host = |name: &str| HostName::parse(name).expect(name);
        let mut agent = Agent::command(vec!["vibe".to_owned()]);
        let api = host("api.mistral.ai");
        agent
            .add_secret("MISTRAL_API_KEY", &api, None, "real-1")
            .expect("a secret");
        agent
            .add_secret("OTHER", &api, Some("X-Other"), "real-2")
            .expect("a secret");
        assert_eq!(agent.env["MISTRAL_API_KEY"], "moat-placeholder-secret-MISTRAL_API_KEY");
        assert_eq!(agent.secrets.len(), KEY_HEADERS.len() + 1);
        assert!(!format!("{agent:?}").contains("real-"), "{agent:?}");
        for (name, at, header, value) in [
            ("MISTRAL_API_KEY", "api.example.com", None, "real-3"),
            ("BROKEN", "api.example.com", None, "real\n3"),
            ("HEADER", "api.example.com", Some("a b"), "real-3"),
            (
                "CLAUDE_CODE_OAUTH_TOKEN",
                "api.anthropic.com",
                None,
                "sk-ant-oat01-real",
            ),
            (
                "AUTH",
                "api.anthropic.com",
                Some("authorization"),
                "Bearer sk-ant-oat01-real",
            ),
            ("TOKEN", "chatgpt.com", None, "real-3"),
        ] {
            let err = agent
                .add_secret(name, &host(at), header, value)
                .expect_err(name)
                .to_string();
            assert!(err.contains(name) && !err.contains("real"), "{err}");
        }
        // Every placeholder stands for one value.
        for name in ["other", "ANTHROPIC", "anthropic"] {
            agent.add_secret(name, &api, None, "real-4").expect(name);
        }
        let mut placeholders: Vec<_> = agent.env.values().map(String::as_str).chain([PLACEHOLDER]).collect();
        placeholders.sort_unstable();
        placeholders.dedup();
        assert_eq!(placeholders.len(), agent.env.len() + 1, "{placeholders:?}");
        let mut claude = Agent::claude([], &key()).expect("agent");
        assert!(claude.add_secret("ANTHROPIC_API_KEY", &api, None, "x").is_err());
    }

    #[test]
    fn policies() {
        use Preset::{Anthropic, AnthropicSubscription, GithubRead, Npm, OpenAi, OpenAiSubscription};
        use Provider::Anthropic as Claude;
        let (key, subscription) = (key(), Access::Subscription);
        let both = "[network]\npresets = [\"anthropic:subscription\", \"openai\", \"npm\"]";
        #[rustfmt::skip]
        let cases = [
            (None, vec![], Some((Claude, &key)), vec![Anthropic]),
            (None, vec![Npm, GithubRead], Some((Claude, &key)), vec![Npm, GithubRead, Anthropic]),
            (Some("[network]\npresets = [\"npm\"]"), vec![Npm], Some((Claude, &key)), vec![Npm, Anthropic]),
            (Some("[network]\npresets = [\"anthropic\"]"), vec![], Some((Claude, &subscription)), vec![AnthropicSubscription]),
            // The API of another provider only if the user asks for it now.
            (Some(both), vec![], Some((Claude, &subscription)), vec![Npm, AnthropicSubscription]),
            (Some(both), vec![], Some((Provider::OpenAi, &key)), vec![Npm, OpenAi]),
            (Some(both), vec![Anthropic, OpenAi], Some((Provider::OpenAi, &subscription)), vec![Npm, Anthropic, OpenAiSubscription]),
            // A command gets what was asked for.
            (Some(both), vec![GithubRead], None, vec![AnthropicSubscription, OpenAi, Npm, GithubRead]),
            // What the user says now wins over the file.
            (Some(both), vec![Anthropic, OpenAiSubscription], None, vec![Npm, Anthropic, OpenAiSubscription]),
            (None, vec![], None, vec![]),
        ];
        for (file, more, model, want) in cases {
            let got = policy(file, &more, &[], Mode::Deny, model).expect("policy");
            assert_eq!(got.presets, want, "{file:?} {more:?}");
        }
        // A limit for the other way to a provider holds, unless there is one for this way.
        for (limits, model, used, want) in [
            (
                "anthropic = \"1 MB\"",
                (Claude, &subscription),
                AnthropicSubscription,
                Limit::Bytes(1_000_000),
            ),
            (
                "anthropic = \"1 MB\"\n\"anthropic:subscription\" = \"2 MB\"",
                (Claude, &subscription),
                AnthropicSubscription,
                Limit::Bytes(2_000_000),
            ),
            (
                "\"openai:subscription\" = \"1 MB\"",
                (Provider::OpenAi, &key),
                OpenAi,
                Limit::Bytes(1_000_000),
            ),
            ("anthropic = \"1 MB\"", (Provider::OpenAi, &key), OpenAi, Limit::None),
        ] {
            let file = format!("[network.upload]\n{limits}");
            let policy = policy(Some(&file), &[], &[], Mode::Deny, Some(model)).expect("policy");
            assert_eq!(policy.upload(Source::Preset(used)), want, "{limits}");
        }
        assert!(Claude.wants_subscription(Some(both), &[]));
        assert!(!Provider::OpenAi.wants_subscription(Some(both), &[]));
        assert!(Provider::OpenAi.wants_subscription(None, &[OpenAiSubscription]));
        assert!(!Claude.wants_subscription(None, &[]));
        assert!(!Claude.wants_subscription(Some(both), &[Anthropic]));
        let err = policy(None, &[OpenAi, Npm, OpenAiSubscription], &[], Mode::Deny, None).expect_err("both");
        assert!(err.to_string().contains("not both"), "{err}");
        assert!(policy(Some("[Network]"), &[], &[], Mode::Deny, None).is_err());
        let ask = policy(Some("[network]\nmode = \"allow\""), &[], &[], Mode::Ask, None).expect("policy");
        assert_eq!(ask.mode, Mode::Allow, "the file wins over the default");
    }

    #[test]
    fn allowed_hosts_come_after_the_file() {
        let file = "[[network.rule]]\nhost = \"a.example.com\"\naction = \"deny\"";
        let hosts = ["a.example.com", "b.example.com"].map(|host| HostPattern::parse(host).expect(host));
        let policy = policy(Some(file), &[], &hosts, Mode::Deny, None).expect("policy");
        assert!(!policy.resolves(&HostName::parse("a.example.com").expect("host")));
        assert!(policy.resolves(&HostName::parse("b.example.com").expect("host")));
    }

    #[test]
    fn a_preset_that_is_left_out_opens_nothing() {
        let file = |presets: &str| format!("[network]\nmode = \"allow\"\npresets = [{presets}]");
        let key = key();
        let openai = Some((Provider::OpenAi, &key));
        for (presets, more, allowed, model, open, closed) in [
            (
                r#""anthropic:subscription", "openai:subscription""#,
                vec![],
                vec![],
                openai,
                vec!["api.openai.com", "example.com"],
                vec![
                    "api.anthropic.com",
                    "platform.claude.com",
                    "chatgpt.com",
                    "auth.openai.com",
                ],
            ),
            (
                r#""anthropic:subscription""#,
                vec![Preset::Anthropic],
                vec![],
                None,
                vec!["api.anthropic.com"],
                vec!["platform.claude.com"],
            ),
            // Somebody who asks for it gets it.
            (
                r#""anthropic""#,
                vec![],
                vec!["api.anthropic.com"],
                openai,
                vec!["api.anthropic.com"],
                vec![],
            ),
        ] {
            let allowed: Vec<_> = allowed.into_iter().filter_map(HostPattern::parse).collect();
            let policy = policy(Some(&file(presets)), &more, &allowed, Mode::Deny, model).expect("policy");
            for (hosts, want) in [(open, true), (closed, false)] {
                for host in hosts {
                    assert_eq!(
                        policy.resolves(&HostName::parse(host).expect(host)),
                        want,
                        "{presets}: {host}"
                    );
                }
            }
        }
    }

    #[test]
    fn codex_gets_no_tip_of_the_day() {
        let model = Some((Provider::OpenAi, &Access::Subscription));
        let policy = policy(None, &[Preset::GithubRead], &[], Mode::Allow, model).expect("policy");
        let host = HostName::parse("raw.githubusercontent.com").expect("host");
        for (path, denied) in [
            ("/openai/codex/main/announcement_tip.toml", true),
            ("/openai/codex/main/README.md", false),
        ] {
            let decision = policy.decide(&moatvm_policy::Request {
                host: &host,
                encrypted: true,
                method: "GET",
                path: &moatvm_policy::RequestPath::parse(path).expect(path),
                query: None,
            });
            assert_eq!(matches!(decision, moatvm_policy::Decision::Deny(_)), denied, "{path}");
        }
    }
}
