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
    /// Reading packages from PyPI.
    Pypi,
    /// Reading crates from crates.io.
    Cargo,
    /// Reading modules from Go's module mirror, as far as it has them, and their checksums.
    Go,
    /// Reading artifacts from Maven Central.
    Maven,
    /// Reading packages from the archives of Debian and Ubuntu.
    Apt,
}

impl Preset {
    pub const ALL: [Self; 11] = [
        Self::Anthropic,
        Self::AnthropicSubscription,
        Self::OpenAi,
        Self::OpenAiSubscription,
        Self::Npm,
        Self::GithubRead,
        Self::Pypi,
        Self::Cargo,
        Self::Go,
        Self::Maven,
        Self::Apt,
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
            Self::Pypi => "pypi",
            Self::Cargo => "cargo",
            Self::Go => "go",
            Self::Maven => "maven",
            Self::Apt => "apt",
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
            Self::Npm | Self::GithubRead | Self::Pypi | Self::Cargo | Self::Go | Self::Maven | Self::Apt => None,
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

    /// The hosts the preset is about. If a registry takes uploads on a host of its own, that one is here as well,
    /// although nothing is allowed there: what belongs to a preset is denied in every mode.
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
                "uploads.github.com",
            ],
            Self::Pypi => &["pypi.org", "files.pythonhosted.org", "upload.pypi.org"],
            Self::Cargo => &["index.crates.io", "static.crates.io", "crates.io"],
            Self::Go => &["proxy.golang.org", "sum.golang.org", "storage.googleapis.com"],
            Self::Maven => &[
                "repo.maven.apache.org",
                "repo1.maven.org",
                "central.sonatype.com",
                "ossrh-staging-api.central.sonatype.com",
            ],
            Self::Apt => &[
                "deb.debian.org",
                "security.debian.org",
                "archive.ubuntu.com",
                "security.ubuntu.com",
                "ports.ubuntu.com",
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
            Self::Npm | Self::Pypi | Self::Cargo | Self::Go | Self::Maven | Self::Apt | Self::GithubRead => None,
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
        // The sources of Debian and Ubuntu images are http:// URLs. apt checks the signature of what it gets.
        let encrypted = request.encrypted || matches!(self, Self::Apt);
        if !encrypted || !self.covers(request) {
            return None;
        }
        match self {
            Self::Anthropic => anthropic(request, Credentials::Sealed),
            Self::AnthropicSubscription => anthropic(request, Credentials::Untouched),
            Self::OpenAi => openai(request).map(|body| (Credentials::Sealed, body)),
            Self::OpenAiSubscription => chatgpt(request).map(|body| (Credentials::Untouched, body)),
            Self::Npm => request.reads().then_some(READ),
            Self::GithubRead => github_read(request),
            Self::Pypi => pypi(request),
            Self::Cargo => cargo(request),
            Self::Go => go(request),
            Self::Maven => maven(request),
            Self::Apt => downloads(request).then_some(READ),
        }
    }

    /// Headers the proxy sets in the requests the preset allows, whatever the guest has put there. For services where
    /// reading alone would let data out. The names are in lower case.
    pub(crate) const fn headers(self) -> &'static [(&'static str, &'static str)] {
        match self {
            // PyPI publishes its download log, with what the client says about itself in this header.
            Self::Pypi => &[("user-agent", "moat")],
            // For a module they do not know, Google's servers ask the server in its path, which can be the attacker's.
            // This tells them to answer only with what they have.
            Self::Go => &[("disable-module-fetch", "true")],
            _ => &[],
        }
    }

    /// Whether the destination gets the path in one fixed spelling. There are many for the same path, with more slashes
    /// or more percent-encoding, and PyPI's log has the one that was sent.
    pub(crate) const fn respells_path(self) -> bool {
        matches!(self, Self::Pypi)
    }

    /// What the preset allows, in words for the agent and the log.
    pub(crate) const fn summary(self) -> &'static str {
        match self {
            Self::Anthropic => "allows only messages, models and settings of the API",
            Self::AnthropicSubscription => "allows only messages, models and settings of the API, and signing in",
            Self::Npm | Self::Pypi | Self::Cargo | Self::Apt => "allows only reading packages",
            Self::OpenAi => "allows only responses and models of the API",
            Self::OpenAiSubscription => "allows only what Codex needs to work and to sign in",
            Self::GithubRead => "allows only cloning, fetching and downloading",
            Self::Go => "allows only reading modules and checksums",
            Self::Maven => "allows only reading artifacts",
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
    if request.host.as_str() == "uploads.github.com" {
        return None;
    }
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

/// Whether the request reads a plain file. No package manager needs a query for that, so there is none to hide data in.
fn downloads(request: &Request<'_>) -> bool {
    request.reads() && request.query.is_none()
}

/// The two forms of the index, and the files. Not the web pages, and nothing on the host for uploads.
fn pypi(request: &Request<'_>) -> Option<Terms> {
    let known = match request.host.as_str() {
        "files.pythonhosted.org" => true,
        "pypi.org" => matches!(request.path.segments().next(), Some("simple" | "pypi")),
        _ => false,
    };
    (known && downloads(request)).then_some(READ)
}

fn cargo(request: &Request<'_>) -> Option<Terms> {
    if request.host.as_str() != "crates.io" {
        return downloads(request).then_some(READ);
    }
    // What `cargo search` and `cargo info` ask. Searching needs a query.
    let mut segments = request.path.segments();
    let api = ["api", "v1", "crates"].iter().all(|want| segments.next() == Some(want));
    (api && request.reads()).then_some(READ)
}

fn go(request: &Request<'_>) -> Option<Terms> {
    if request.host.as_str() != "storage.googleapis.com" {
        return downloads(request).then_some(READ);
    }
    // The mirror redirects to its own bucket for large files such as toolchains, with a signature in the query.
    let mut segments = request.path.segments();
    let of_mirror = segments.next() == Some("proxy-golang-org-prod") && segments.next().is_some();
    (of_mirror && request.reads()).then_some(READ)
}

/// Nothing on the hosts where artifacts are published.
fn maven(request: &Request<'_>) -> Option<Terms> {
    let repository = matches!(request.host.as_str(), "repo.maven.apache.org" | "repo1.maven.org");
    (repository && downloads(request)).then_some(READ)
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
    fn package_sources() {
        use Preset::{Apt, Cargo, Go, Maven, Pypi};
        for (preset, request, allowed) in [
            (Pypi, "GET https://pypi.org/simple/requests/", true),
            (Pypi, "GET https://pypi.org/pypi/requests/2.32.0/json", true),
            (Pypi, "GET https://files.pythonhosted.org/packages/a/b/c/x.whl", true),
            (Pypi, "HEAD https://files.pythonhosted.org/packages/a/b/c/x.whl", true),
            (Pypi, "GET http://pypi.org/simple/requests/", false),
            (Pypi, "GET https://pypi.org/simple/requests/?data", false),
            (
                Pypi,
                "GET https://files.pythonhosted.org/packages/a/b/c/x.whl?data",
                false,
            ),
            (Pypi, "POST https://upload.pypi.org/legacy/", false), // twine upload
            (Pypi, "GET https://upload.pypi.org/legacy/", false),
            (Pypi, "POST https://pypi.org/legacy/", false),
            (Pypi, "POST https://pypi.org/pypi", false), // XML-RPC
            (Pypi, "POST https://pypi.org/simple/requests/", false),
            (Pypi, "POST https://pypi.org/_/oidc/mint-token", false),
            (Pypi, "GET https://pypi.org/project/requests/", false),
            (Pypi, "GET https://pypi.org/simplex/requests/", false),
            (Pypi, "GET https://pypi.org/", false),
            (Pypi, "GET https://test.pypi.org/simple/requests/", false),
            (Cargo, "GET https://index.crates.io/config.json", true),
            (Cargo, "GET https://index.crates.io/se/rd/serde", true),
            (Cargo, "GET https://static.crates.io/crates/serde/1.0.0/download", true),
            (Cargo, "GET https://crates.io/api/v1/crates?q=serde&per_page=10", true), // cargo search
            (Cargo, "GET https://crates.io/api/v1/crates/serde/1.0.0/download", true),
            (Cargo, "GET http://index.crates.io/config.json", false),
            (Cargo, "GET https://index.crates.io/se/rd/serde?data", false),
            (Cargo, "PUT https://crates.io/api/v1/crates/new", false), // cargo publish
            (Cargo, "DELETE https://crates.io/api/v1/crates/serde/1.0.0/yank", false),
            (Cargo, "PUT https://crates.io/api/v1/crates/serde/owners", false),
            (Cargo, "POST https://crates.io/api/v1/trusted_publishing/tokens", false),
            (Cargo, "GET https://crates.io/api/v1/me", false),
            (Cargo, "GET https://crates.io/crates/serde", false),
            (Go, "GET https://proxy.golang.org/golang.org/x/text/@v/list", true),
            (
                Go,
                "GET https://proxy.golang.org/github.com/!burnt!sushi/toml/@v/v1.0.0.zip",
                true,
            ),
            (Go, "GET https://sum.golang.org/lookup/golang.org/x/text@v0.14.0", true),
            (Go, "GET https://sum.golang.org/tile/8/0/x001/234.p/5", true),
            (
                Go,
                "GET https://storage.googleapis.com/proxy-golang-org-prod/a.zip?Signature=x",
                true,
            ),
            (Go, "GET http://proxy.golang.org/golang.org/x/text/@v/list", false),
            (Go, "GET https://proxy.golang.org/golang.org/x/text/@v/list?data", false),
            (Go, "POST https://proxy.golang.org/golang.org/x/text/@v/list", false),
            (Go, "GET https://storage.googleapis.com/attacker/a.zip", false),
            (Go, "GET https://storage.googleapis.com/proxy-golang-org-prod", false),
            (
                Go,
                "GET https://storage.googleapis.com/proxy-golang-org-prod-2/a.zip",
                false,
            ),
            (
                Go,
                "PUT https://storage.googleapis.com/proxy-golang-org-prod/a.zip",
                false,
            ),
            (
                Go,
                "GET https://proxy-golang-org-prod.storage.googleapis.com/a.zip",
                false,
            ),
            (Go, "GET https://index.golang.org/index", false),
            (
                Maven,
                "GET https://repo.maven.apache.org/maven2/junit/junit/maven-metadata.xml",
                true,
            ),
            (
                Maven,
                "HEAD https://repo1.maven.org/maven2/junit/junit/4.13.2/junit-4.13.2.jar",
                true,
            ),
            (
                Maven,
                "GET http://repo1.maven.org/maven2/junit/junit/maven-metadata.xml",
                false,
            ),
            (
                Maven,
                "GET https://repo1.maven.org/maven2/junit/junit/maven-metadata.xml?data",
                false,
            ),
            (Maven, "PUT https://repo1.maven.org/maven2/a/b/1/b-1.jar", false), // mvn deploy
            (
                Maven,
                "POST https://central.sonatype.com/api/v1/publisher/upload",
                false,
            ),
            (
                Maven,
                "GET https://central.sonatype.com/api/v1/publisher/published",
                false,
            ),
            (Apt, "GET http://deb.debian.org/debian/dists/trixie/InRelease", true),
            (
                Maven,
                "PUT https://ossrh-staging-api.central.sonatype.com/service/local/staging/deploy/maven2/a",
                false,
            ),
            (
                Maven,
                "GET https://ossrh-staging-api.central.sonatype.com/service/local/",
                false,
            ),
            (Apt, "GET https://deb.debian.org/debian/dists/trixie/InRelease", true),
            (
                Apt,
                "GET http://security.debian.org/debian-security/dists/trixie-security/InRelease",
                true,
            ),
            (
                Apt,
                "GET http://archive.ubuntu.com/ubuntu/pool/main/g/git/git_2.51.0-1_amd64.deb",
                true,
            ),
            (
                Apt,
                "GET http://ports.ubuntu.com/ubuntu-ports/dists/noble/InRelease",
                true,
            ),
            (
                Apt,
                "GET http://deb.debian.org/debian/dists/trixie/InRelease?data",
                false,
            ),
            (Apt, "POST http://deb.debian.org/debian/", false),
            (Apt, "PUT https://archive.ubuntu.com/ubuntu/x", false),
            (
                Apt,
                "GET http://ppa.launchpadcontent.net/attacker/ppa/ubuntu/dists/noble/InRelease",
                false,
            ),
        ] {
            assert_eq!(allows(preset, request), allowed.then_some(READ), "{request}");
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
            for (name, _) in preset.headers() {
                assert_eq!(name.to_ascii_lowercase(), *name, "{preset}");
            }
        }
        assert_eq!(Preset::parse("NPM"), None);
    }
}
