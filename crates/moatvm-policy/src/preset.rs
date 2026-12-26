//! The presets: what reading looks like at a service, maintained with Moat.

use std::fmt;

use crate::{Body, Credentials, Limit, Request};

/// A set of rules for one service, named in the `presets` of a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Preset {
    /// The Anthropic API with the session's own key.
    Anthropic,
    /// The Anthropic API and the sign-in with a Claude subscription, done by the user inside the VM. Moat does not
    /// look at the credentials of these requests, so nothing stops an agent from using another account.
    AnthropicSubscription,
    /// The OpenAI API with the session's own key, as far as Codex needs it.
    OpenAi,
    /// Codex with a ChatGPT subscription, signed in by the user inside the VM. As with [`Self::AnthropicSubscription`],
    /// Moat does not look at the credentials.
    OpenAiSubscription,
    /// Reading packages from the npm registry.
    Npm,
    /// Cloning and fetching repositories, downloading releases and raw files, reading the API.
    GithubRead,
}

impl Preset {
    pub const ALL: [Self; 6] = [
        Self::Anthropic,
        Self::AnthropicSubscription,
        Self::OpenAi,
        Self::OpenAiSubscription,
        Self::Npm,
        Self::GithubRead,
    ];

    /// The name in a policy.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::AnthropicSubscription => "anthropic:subscription",
            Self::OpenAi => "openai",
            Self::OpenAiSubscription => "openai:subscription",
            Self::Npm => "npm",
            Self::GithubRead => "github-read",
        }
    }

    /// The other way to the same provider. The two exclude each other: one replaces credentials, the other leaves them
    /// alone, and whichever came first would decide.
    pub const fn excludes(self) -> Option<Self> {
        match self {
            Self::Anthropic => Some(Self::AnthropicSubscription),
            Self::AnthropicSubscription => Some(Self::Anthropic),
            Self::OpenAi => Some(Self::OpenAiSubscription),
            Self::OpenAiSubscription => Some(Self::OpenAi),
            Self::Npm | Self::GithubRead => None,
        }
    }

    /// The first preset in the list that comes with the one it excludes, and that one.
    pub fn conflict(presets: &[Self]) -> Option<(Self, Self)> {
        presets.iter().find_map(|preset| {
            let other = preset.excludes().filter(|other| presets.contains(other))?;
            Some((*preset, other))
        })
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|preset| preset.name() == name)
    }

    /// The hosts the preset is about.
    pub const fn hosts(self) -> &'static [&'static str] {
        match self {
            Self::Anthropic => &["api.anthropic.com"],
            Self::AnthropicSubscription => &["api.anthropic.com", "platform.claude.com"],
            Self::OpenAi => &["api.openai.com"],
            Self::OpenAiSubscription => &["chatgpt.com", "auth.openai.com"],
            Self::Npm => &["registry.npmjs.org"],
            Self::GithubRead => &[
                "github.com",
                "api.github.com",
                "codeload.github.com",
                "raw.githubusercontent.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com",
            ],
        }
    }
}

impl Preset {
    /// How much a session may send because of this preset, if not the default. A session sends its whole context to a
    /// model again and again, and that is what the API is for. Every preset is named here, so that nobody forgets to
    /// decide about a new one.
    pub(crate) const fn upload(self) -> Option<Limit> {
        match self {
            Self::Anthropic | Self::AnthropicSubscription | Self::OpenAi | Self::OpenAiSubscription => {
                Some(Limit::None)
            }
            Self::Npm | Self::GithubRead => None,
        }
    }
}

/// What a preset grants to a request it allows.
pub(crate) type Terms = (Credentials, Body);

/// Nothing leaves in the body, and nobody else's account is used.
const READ: Terms = (Credentials::Sealed, Body::None);

impl Preset {
    pub(crate) fn covers(self, request: &Request<'_>) -> bool {
        self.hosts().contains(&request.host.as_str())
    }

    /// The terms on which the preset allows the request. `None` if it does not.
    pub(crate) fn allows(self, request: &Request<'_>) -> Option<Terms> {
        if !request.encrypted || !self.covers(request) {
            return None;
        }
        match self {
            Self::Anthropic => anthropic(request, Credentials::Sealed),
            Self::AnthropicSubscription => anthropic(request, Credentials::Untouched),
            Self::OpenAi => openai(request).map(|body| (Credentials::Sealed, body)),
            Self::OpenAiSubscription => chatgpt(request).map(|body| (Credentials::Untouched, body)),
            Self::Npm => request.reads().then_some(READ),
            Self::GithubRead => github_read(request),
        }
    }

    /// What the preset allows, in words for the agent and the log.
    pub(crate) const fn summary(self) -> &'static str {
        match self {
            Self::Anthropic => "allows only messages, models and settings of the API",
            Self::AnthropicSubscription => "allows only messages, models and settings of the API, and signing in",
            Self::OpenAi => "allows only responses and models of the API",
            Self::OpenAiSubscription => "allows only what Codex needs to work and to sign in",
            Self::Npm => "allows only reading packages",
            Self::GithubRead => "allows only cloning, fetching and downloading",
        }
    }
}

/// The endpoints Claude Code needs. Not the Files API, batches of other keys, Managed Agents or the Admin API.
fn anthropic(request: &Request<'_>, credentials: Credentials) -> Option<Terms> {
    let segments: Vec<_> = request.path.segments().collect();
    if request.host.as_str() == "platform.claude.com" {
        let body = match (request.method, segments.as_slice()) {
            ("POST", ["v1", "oauth", "token"]) => Body::Any,
            ("GET" | "HEAD", ["v1", "oauth", ..]) => Body::None,
            _ => return None,
        };
        return Some((credentials, body));
    }
    let body = match (request.method, segments.as_slice()) {
        ("POST", ["v1", "messages", ..]) => Body::AnthropicMessages,
        ("GET" | "HEAD", ["v1", "models", ..] | ["api", ..]) => Body::None,
        _ => return None,
    };
    Some((credentials, body))
}

/// The endpoints Codex needs. Not files, stored responses, batches, containers, administration or Chat Completions.
fn openai(request: &Request<'_>) -> Option<Body> {
    let segments: Vec<_> = request.path.segments().collect();
    match (request.method, segments.as_slice()) {
        ("POST", ["v1", "responses"] | ["v1", "responses", "compact" | "input_tokens"]) => Some(Body::OpenAiResponses),
        ("GET" | "HEAD", ["v1", "models", ..]) => Some(Body::None),
        _ => None,
    }
}

/// The same for Codex with a subscription, and signing in with a device code.
fn chatgpt(request: &Request<'_>) -> Option<Body> {
    let segments: Vec<_> = request.path.segments().collect();
    if request.host.as_str() == "auth.openai.com" {
        let signs_in = matches!(
            segments.as_slice(),
            ["api", "accounts", "deviceauth", "usercode" | "token"] | ["oauth", "token"]
        );
        return (request.method == "POST" && signs_in).then_some(Body::Any);
    }
    let ["backend-api", rest @ ..] = segments.as_slice() else {
        return None;
    };
    match (request.method, rest) {
        ("POST", ["codex", "responses"] | ["codex", "responses", "compact"]) => Some(Body::OpenAiResponses),
        // Which models, which workspace, how much is left.
        (
            "GET",
            ["codex", "models"] | ["wham", "accounts", "check"] | ["wham", "settings", "user"] | ["wham", "usage"],
        ) => Some(Body::None),
        _ => None,
    }
}

fn github_read(request: &Request<'_>) -> Option<Terms> {
    if request.host.as_str() != "github.com" {
        // Reading the API, archives, raw files and release assets.
        return request.reads().then_some(READ);
    }
    let segments: Vec<_> = request.path.segments().collect();
    let [_owner, _repository, rest @ ..] = segments.as_slice() else {
        return None;
    };
    match (request.method, rest) {
        // A push asks for `service=git-receive-pack` here. The query is compared as a whole, so that no second
        // `service` can hide in it.
        ("GET", ["info", "refs"]) => (request.query == Some("service=git-upload-pack")).then_some(READ),
        // Fetching sends the commits the client wants and has, to GitHub and nobody else.
        ("POST", ["git-upload-pack"]) => Some((Credentials::Sealed, Body::Any)),
        // A tag can have slashes in it: `@biomejs/biome@2.0.0`.
        ("GET" | "HEAD", ["releases", "download", _, .., _] | ["releases", "latest", "download", _]) => Some(READ),
        ("GET" | "HEAD", ["archive" | "raw", _, ..]) => Some(READ),
        _ => None,
    }
}

impl fmt::Display for Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HostName, RequestPath};

    fn allows(preset: Preset, request: &str) -> Option<Terms> {
        let (method, url) = request.split_once(' ').expect("method and URL");
        let (scheme, rest) = url.split_once("://").expect("scheme");
        let (host, path) = rest.split_at(rest.find('/').expect("path"));
        let (path, query) = path
            .split_once('?')
            .map_or((path, None), |(path, query)| (path, Some(query)));
        preset.allows(&Request {
            host: &HostName::parse(host).expect(host),
            encrypted: scheme == "https",
            method,
            path: &RequestPath::parse(path).expect(path),
            query,
        })
    }

    #[test]
    fn npm() {
        for (request, want) in [
            ("GET https://registry.npmjs.org/react", Some(READ)),
            ("GET https://registry.npmjs.org/@types%2fnode", Some(READ)),
            ("HEAD https://registry.npmjs.org/react/-/react-19.0.0.tgz", Some(READ)),
            ("GET http://registry.npmjs.org/react", None),
            ("PUT https://registry.npmjs.org/react", None), // npm publish
            ("DELETE https://registry.npmjs.org/react/-rev/1", None),
            ("PUT https://registry.npmjs.org/-/user/org.couchdb.user:me", None), // npm login
            ("POST https://registry.npmjs.org/-/v1/login", None),
            (
                "POST https://registry.npmjs.org/-/npm/v1/security/advisories/bulk",
                None,
            ), // npm audit
            ("GET https://npmjs.org/react", None),
        ] {
            assert_eq!(allows(Preset::Npm, request), want, "{request}");
        }
    }

    #[test]
    fn github_read() {
        const FETCH: Terms = (Credentials::Sealed, Body::Any);
        for (request, want) in [
            (
                "GET https://github.com/moatvm/moat.git/info/refs?service=git-upload-pack",
                Some(READ),
            ),
            (
                "GET https://github.com/moatvm/moat/info/refs?service=git-upload-pack",
                Some(READ),
            ),
            ("POST https://github.com/moatvm/moat.git/git-upload-pack", Some(FETCH)),
            (
                "GET https://github.com/o/r/releases/download/v1/tool.tar.gz",
                Some(READ),
            ),
            (
                "GET https://github.com/o/r/releases/latest/download/tool.tar.gz",
                Some(READ),
            ),
            (
                "GET https://github.com/biomejs/biome/releases/download/%40biomejs%2Fbiome%402.0.0/biome-linux-x64",
                Some(READ),
            ),
            (
                "GET https://github.com/o/r/releases/download/a/b/tool.tar.gz",
                Some(READ),
            ),
            ("GET https://github.com/o/r/releases/download/v1", None),
            ("POST https://github.com/o/r/releases/download/a/b/tool.tar.gz", None),
            ("GET https://github.com/o/r/archive/refs/tags/v1.tar.gz", Some(READ)),
            ("GET https://github.com/o/r/raw/main/a/b.txt", Some(READ)),
            ("GET https://api.github.com/repos/o/r/issues", Some(READ)),
            ("GET https://raw.githubusercontent.com/o/r/main/README.md", Some(READ)),
            ("GET https://release-assets.githubusercontent.com/x?sig=y", Some(READ)),
            // Pushing.
            (
                "GET https://github.com/o/r.git/info/refs?service=git-receive-pack",
                None,
            ),
            (
                "GET https://github.com/o/r.git/info/refs?service=git-upload-pack&service=git-receive-pack",
                None,
            ),
            (
                "GET https://github.com/o/r.git/info/refs?service=git%2Dreceive-pack",
                None,
            ),
            ("GET https://github.com/o/r.git/info/refs", None),
            ("POST https://github.com/o/r.git/git-receive-pack", None),
            ("POST https://github.com/o/r.git/git-upload-pack/", None),
            // Writing in other ways.
            ("POST https://api.github.com/gists", None),
            ("POST https://api.github.com/repos/o/r/issues/1/comments", None),
            ("POST https://api.github.com/graphql", None),
            ("PATCH https://api.github.com/gists/1", None),
            ("POST https://github.com/login/oauth/access_token", None),
            ("POST https://github.com/o/r.git/info/lfs/objects/batch", None),
            // Pages count visits and referrers for the owner of a repository.
            ("GET https://github.com/o/r", None),
            ("GET https://github.com/o/r/issues", None),
            ("GET https://gist.github.com/o/1", None),
            ("GET https://uploads.github.com/repos/o/r/releases/1/assets", None),
        ] {
            assert_eq!(allows(Preset::GithubRead, request), want, "{request}");
        }
    }

    #[test]
    fn anthropic() {
        let sealed = |body| Some((Credentials::Sealed, body));
        let untouched = |body| Some((Credentials::Untouched, body));
        for (request, key, subscription) in [
            (
                "POST https://api.anthropic.com/v1/messages?beta=true",
                sealed(Body::AnthropicMessages),
                untouched(Body::AnthropicMessages),
            ),
            (
                "POST https://api.anthropic.com/v1/messages/count_tokens",
                sealed(Body::AnthropicMessages),
                untouched(Body::AnthropicMessages),
            ),
            (
                "GET https://api.anthropic.com/v1/models",
                sealed(Body::None),
                untouched(Body::None),
            ),
            (
                "GET https://api.anthropic.com/api/claude_code/settings",
                sealed(Body::None),
                untouched(Body::None),
            ),
            (
                "POST https://platform.claude.com/v1/oauth/token",
                None,
                untouched(Body::Any),
            ),
            (
                "GET https://platform.claude.com/v1/oauth/hello",
                None,
                untouched(Body::None),
            ),
            ("GET https://platform.claude.com/settings/keys", None, None),
            ("POST http://api.anthropic.com/v1/messages", None, None),
            ("POST https://api.anthropic.com/v1/files", None, None),
            ("GET https://api.anthropic.com/v1/files", None, None),
            ("POST https://api.anthropic.com/v1/oauth/token", None, None),
            ("POST https://api.anthropic.com/api/event_logging/v2/batch", None, None), // telemetry
            ("POST https://api.anthropic.com/v1/sessions", None, None),
            ("GET https://api.anthropic.com/v1/organizations/api_keys", None, None),
            ("POST https://mcp-proxy.anthropic.com/v1/mcp/x", None, None),
        ] {
            assert_eq!(allows(Preset::Anthropic, request), key, "{request}");
            assert_eq!(
                allows(Preset::AnthropicSubscription, request),
                subscription,
                "{request}"
            );
        }
    }

    #[test]
    fn openai() {
        let sealed = |body| Some((Credentials::Sealed, body));
        for (request, want) in [
            (
                "POST https://api.openai.com/v1/responses",
                sealed(Body::OpenAiResponses),
            ),
            (
                "POST https://api.openai.com/v1/responses/compact",
                sealed(Body::OpenAiResponses),
            ),
            (
                "POST https://api.openai.com/v1/responses/input_tokens",
                sealed(Body::OpenAiResponses),
            ),
            ("GET https://api.openai.com/v1/models", sealed(Body::None)),
            ("GET https://api.openai.com/v1/models/gpt-6", sealed(Body::None)),
            ("GET https://api.openai.com/v1/responses", None), // a WebSocket
            ("GET https://api.openai.com/v1/responses/resp_1", None),
            ("POST https://api.openai.com/v1/responses/resp_1/cancel", None),
            ("POST http://api.openai.com/v1/responses", None),
            ("DELETE https://api.openai.com/v1/models/ft:mine", None),
            ("POST https://api.openai.com/v1/files", None),
            ("POST https://api.openai.com/v1/containers", None),
            ("POST https://api.openai.com/v1/chat/completions", None),
            ("GET https://api.openai.com/v1/organization/admin_api_keys", None),
            ("POST https://ab.chatgpt.com/otlp/v1/metrics", None), // telemetry
        ] {
            assert_eq!(allows(Preset::OpenAi, request), want, "{request}");
        }
    }

    #[test]
    fn chatgpt() {
        let untouched = |body| Some((Credentials::Untouched, body));
        for (request, want) in [
            (
                "POST https://chatgpt.com/backend-api/codex/responses",
                untouched(Body::OpenAiResponses),
            ),
            (
                "POST https://chatgpt.com/backend-api/codex/responses/compact",
                untouched(Body::OpenAiResponses),
            ),
            (
                "GET https://chatgpt.com/backend-api/codex/models?client_version=0.180.0",
                untouched(Body::None),
            ),
            (
                "GET https://chatgpt.com/backend-api/wham/accounts/check",
                untouched(Body::None),
            ),
            (
                "POST https://auth.openai.com/api/accounts/deviceauth/usercode",
                untouched(Body::Any),
            ),
            (
                "POST https://auth.openai.com/api/accounts/deviceauth/token",
                untouched(Body::Any),
            ),
            ("POST https://auth.openai.com/oauth/token", untouched(Body::Any)),
            ("POST https://auth.openai.com/oauth/revoke", None),
            ("GET https://auth.openai.com/oauth/token", None),
            ("GET https://chatgpt.com/backend-api/codex/responses", None), // a WebSocket
            ("GET https://chatgpt.com/backend-api/conversations", None),
            ("POST https://chatgpt.com/backend-api/conversation", None),
            ("POST https://chatgpt.com/backend-api/wham/tasks", None),
            ("POST https://chatgpt.com/backend-api/share/create", None),
            ("GET https://chatgpt.com/", None),
            ("POST https://api.openai.com/v1/responses", None),
        ] {
            assert_eq!(allows(Preset::OpenAiSubscription, request), want, "{request}");
        }
    }

    #[test]
    fn names_and_hosts_are_valid() {
        for preset in Preset::ALL {
            assert_eq!(Preset::parse(preset.name()), Some(preset));
            for host in preset.hosts() {
                let parsed = HostName::parse(host).expect(host);
                assert_eq!(parsed.as_str(), *host, "written in the form it is compared in");
            }
        }
        assert_eq!(Preset::parse("NPM"), None);
    }
}
