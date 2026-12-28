//! Reading a policy from `moat.toml`.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

use crate::{Action, HostPattern, Limit, Mode, PathPattern, Policy, Preset, Rule, Uploads};

/// Why a policy could not be read.
#[derive(Debug)]
pub enum Error {
    /// Not TOML, or a field that is unknown, missing or of the wrong type.
    Syntax(toml::de::Error),
    /// A name in `presets` that is not a preset.
    Preset(String),
    /// Two presets that exclude each other, such as `anthropic` and `anthropic:subscription`.
    Both(Preset, Preset),
    /// A `host` that is neither a host name nor `*.` and a host name.
    Host(String),
    /// A `methods` that is empty or holds something that is not in `METHODS`.
    Methods(String),
    /// A `path` that is not a path pattern.
    Path(String),
    /// An `upload` that is not a size.
    Upload(String),
    /// A rule cannot be added to this file: see [`crate::with_rule`].
    NotAppended,
    /// A `script` that is not a path in the repository.
    Script(String),
    /// A `user` that cannot be the name or the number of one.
    User(String),
    /// A version of an agent that is neither a whole version nor a tag.
    Version(String),
    /// A path in `[output]` that is not one in the workspace.
    Output(String),
    /// Too many of them.
    Outputs,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // It quotes the line, and that can hold anything.
            Self::Syntax(err) => {
                f.write_str("policy: ")?;
                err.to_string().chars().try_for_each(|c| match c {
                    '\n' | ' '..='~' => write!(f, "{c}"),
                    _ => write!(f, "{}", c.escape_debug()),
                })
            }
            Self::Preset(name) => {
                let known: Vec<_> = Preset::ALL.iter().map(|preset| preset.name()).collect();
                write!(f, "policy: unknown preset {name:?} (known: {})", known.join(", "))
            }
            Self::Both(one, other) => {
                write!(f, "policy: use either the preset {one} or {other}, not both")
            }
            Self::Host(host) => write!(f, "policy: {host:?} is not a host name or *.<host name>"),
            Self::Methods(host) => {
                write!(
                    f,
                    "policy: methods of the rule for {host:?} must be at least one of {}",
                    METHODS.join(", ")
                )
            }
            Self::Path(path) => write!(
                f,
                "policy: {path:?} is not a path pattern (a path with * for one segment and /** at the end)"
            ),
            Self::Upload(size) => write!(
                f,
                "policy: {size:?} is not a size such as 500 kB, 10 MB or 2 GB, or none"
            ),
            Self::NotAppended => f.write_str("policy: the file has its rules in a form that nothing can be added to"),
            Self::Script(script) => write!(
                f,
                "setup: {script:?} is not the path of a file in the repository, such as scripts/setup.sh"
            ),
            Self::User(user) => write!(f, "setup: {user:?} is not a user such as root, 1000 or name:group"),
            Self::Version(version) => write!(
                f,
                "agents: {version:?} is neither a whole version such as 1.2.3 nor a tag such as latest"
            ),
            Self::Output(path) => write!(
                f,
                "output: {path:?} is not the path of a file or a directory in the repository, such as dist"
            ),
            Self::Outputs => write!(f, "output: more than {MAX_OUTPUTS} paths"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Syntax(err) => Some(err),
            _ => None,
        }
    }
}

/// The methods a rule can name: those of HTTP (RFC 9110, PATCH, QUERY) and WebDAV. A closed list, because a `deny` rule
/// with a misspelled method would never match. `CONNECT` and `TRACE` are not in it: the proxy takes the first for
/// itself and never lets the second through.
const METHODS: [&str; 17] = [
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
    "QUERY",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
    "REPORT",
    "SEARCH",
];

/// `moat.toml`. Another part of Moat that gets a table of its own has to add it here: a table that nobody knows can be
/// a misspelled `[network]`, and to ignore it would be to ignore the policy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    network: Network,
    setup: Option<SetupTable>,
    #[serde(default)]
    agents: AgentsTable,
    #[serde(default)]
    output: OutputTable,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OutputTable {
    #[serde(default)]
    paths: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentsTable {
    claude: Option<String>,
    codex: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupTable {
    script: String,
    user: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    mode: Option<ModeName>,
    #[serde(default)]
    presets: Vec<String>,
    #[serde(default)]
    rule: Vec<RuleTable>,
    /// Limits by the name of a preset, or `default`.
    #[serde(default)]
    upload: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleTable {
    host: String,
    methods: Option<Vec<String>>,
    path: Option<String>,
    #[serde(default)]
    http: bool,
    action: ActionName,
    upload: Option<String>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ModeName {
    Deny,
    Ask,
    Allow,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ActionName {
    Allow,
    Deny,
    Ask,
}

impl Policy {
    /// Reads the `[network]` table of a `moat.toml`. `default_mode` applies if the file does not set a mode.
    ///
    /// Everything in the file must be understood: a policy with a typo is an error, not a policy that means something
    /// else.
    pub fn from_toml(text: &str, default_mode: Mode) -> Result<Self, Error> {
        let Network {
            mode,
            presets,
            rule,
            upload,
        } = toml::from_str::<File>(text).map_err(Error::Syntax)?.network;
        let preset = |name: String| Preset::parse(&name).ok_or(Error::Preset(name));
        let presets: Vec<_> = presets.into_iter().map(preset).collect::<Result<_, _>>()?;
        if let Some((one, other)) = Preset::conflict(&presets) {
            return Err(Error::Both(one, other));
        }
        let mut uploads = Uploads::default();
        for (name, size) in upload {
            let limit = parse_limit(size)?;
            if name == "default" {
                uploads.default = limit;
            } else {
                uploads.presets.push((preset(name)?, limit));
            }
        }
        Ok(Self {
            mode: match mode {
                None => default_mode,
                Some(ModeName::Deny) => Mode::Deny,
                Some(ModeName::Ask) => Mode::Ask,
                Some(ModeName::Allow) => Mode::Allow,
            },
            rules: rule.into_iter().map(parse_rule).collect::<Result<_, _>>()?,
            presets,
            uploads,
        })
    }
}

/// The `[setup]` table: a script of the repository that prepares the VM for the agent (`docs/setup.md`).
///
/// It is not part of the [`Policy`], because it opens nothing: the script has the network of the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
    /// Its path, relative to the root of the repository.
    pub script: String,
    /// Who runs it in the VM, as [`is_user`] knows it. `None`: the user of the image.
    pub user: Option<String>,
}

impl Setup {
    /// Reads the `[setup]` table of a `moat.toml`, if there is one.
    pub fn from_toml(text: &str) -> Result<Option<Self>, Error> {
        let Some(SetupTable { script, user }) = toml::from_str::<File>(text).map_err(Error::Syntax)?.setup else {
            return Ok(None);
        };
        // The script runs in the VM, where it does no harm. This is for whoever has mistyped it.
        let path = script.strip_prefix("./").unwrap_or(&script);
        if !is_relative(path) {
            return Err(Error::Script(script));
        }
        if let Some(user) = user.as_ref().filter(|user| !is_user(user)) {
            return Err(Error::User(user.clone()));
        }
        Ok(Some(Self {
            script: path.to_owned(),
            user,
        }))
    }
}

/// The `[output]` table: what of the workspace comes back besides the commits (`docs/output.md`).
///
/// It is not part of the [`Policy`], because it opens nothing: where the files go and how much there may be is up to the
/// user.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outputs {
    /// As [`output_path`] returns them.
    pub paths: Vec<String>,
}

/// The most paths that a session brings back.
pub const MAX_OUTPUTS: usize = 64;

impl Outputs {
    /// Reads the `[output]` table of a `moat.toml`.
    pub fn from_toml(text: &str) -> Result<Self, Error> {
        let OutputTable { paths } = toml::from_str::<File>(text).map_err(Error::Syntax)?.output;
        if paths.len() > MAX_OUTPUTS {
            return Err(Error::Outputs);
        }
        let path = |path: String| output_path(&path).ok_or(Error::Output(path));
        let paths = paths.into_iter().map(path).collect::<Result<_, _>>()?;
        Ok(Self { paths })
    }
}

/// The path of a file or a directory in the workspace, without `./` in front and `/` at the end. `None` if it leads
/// somewhere else, or to all of the workspace.
pub fn output_path(text: &str) -> Option<String> {
    let path = text.strip_prefix("./").unwrap_or(text);
    let path = path.strip_suffix('/').unwrap_or(path);
    is_relative(path).then(|| path.to_owned())
}

/// Whether this is the path of something below a directory, in its shortest form.
fn is_relative(path: &str) -> bool {
    let is_name = |part: &str| !matches!(part, "" | "." | "..") && !part.contains(char::is_control);
    path.len() <= MAX_PATH && path.split('/').all(is_name)
}

/// The `[agents]` table: which versions Moat installs if the image does not have the agent (`docs/setup.md`).
///
/// It is not part of the [`Policy`], because it opens nothing: the package and the registry are always the same.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentVersions {
    pub claude: Option<String>,
    pub codex: Option<String>,
}

impl AgentVersions {
    /// Reads the `[agents]` table of a `moat.toml`.
    pub fn from_toml(text: &str) -> Result<Self, Error> {
        let AgentsTable { claude, codex } = toml::from_str::<File>(text).map_err(Error::Syntax)?.agents;
        for version in [&claude, &codex].into_iter().flatten() {
            if !is_agent_version(version) {
                return Err(Error::Version(version.clone()));
            }
        }
        Ok(Self { claude, codex })
    }
}

/// Whether this is a whole version (`1.2.3`, `1.2.3-alpha.4`) or a tag on npm (`latest`).
///
/// npm takes much more after the `@` of a package: another package, a URL, a file, a Git repository. None of that may get
/// there, because the text can come from the repository. Ranges are left out as well, so that it is clear what is meant.
pub fn is_agent_version(version: &str) -> bool {
    let is_word = |word: &str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let is_number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if version.len() > 64 {
        return false;
    }
    if version.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return is_word(version);
    }
    let (numbers, pre) = match version.split_once('-') {
        Some((numbers, pre)) => (numbers, Some(pre)),
        None => (version, None),
    };
    // npm takes what ends like an archive for a file. It looks for `tar.gz` with any character in place of the dot.
    let is_archive = |pre: &str| {
        let last = pre.rsplit('.').next().unwrap_or_default();
        let last = last.to_ascii_lowercase();
        matches!(
            last.as_bytes(),
            b"tgz" | b"tar" | b"gz" | [b't', b'a', b'r', _, b'g', b'z']
        )
    };
    numbers.split('.').count() == 3
        && numbers.split('.').all(is_number)
        && pre.is_none_or(|pre| pre.split('.').all(is_word) && !is_archive(pre))
}

/// The longest path of a script or an output.
const MAX_PATH: usize = 1024;

/// Whether this can be a user of the VM: a name or a number, or two of them for the user and the group.
pub fn is_user(user: &str) -> bool {
    let is_name = |name: &str| {
        (1..=64).contains(&name.len())
            && !name.starts_with('-')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    match user.split_once(':') {
        Some((user, group)) => is_name(user) && is_name(group),
        None => is_name(user),
    }
}

fn parse_limit(size: String) -> Result<Limit, Error> {
    Limit::parse(&size).ok_or(Error::Upload(size))
}

fn parse_rule(rule: RuleTable) -> Result<Rule, Error> {
    let Some(host) = HostPattern::parse(&rule.host) else {
        return Err(Error::Host(rule.host));
    };
    if let Some(methods) = &rule.methods
        && (methods.is_empty() || !methods.iter().all(|m| METHODS.contains(&m.as_str())))
    {
        return Err(Error::Methods(rule.host));
    }
    let path = match rule.path {
        None => None,
        Some(path) => Some(PathPattern::parse(&path).ok_or(Error::Path(path))?),
    };
    Ok(Rule {
        host,
        methods: rule.methods,
        path,
        http: rule.http,
        action: match rule.action {
            ActionName::Allow => Action::Allow,
            ActionName::Deny => Action::Deny,
            ActionName::Ask => Action::Ask,
        },
        upload: rule.upload.map(parse_limit).transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_policy() {
        // The example from docs/concept.md, with a path.
        let policy = Policy::from_toml(
            r#"
            [network]
            mode = "allow"
            presets = ["anthropic", "npm", "github-read"]

            [[network.rule]]
            host = "api.stripe.com"
            methods = ["GET"]
            path = "/v1/**"
            action = "ask"
            "#,
            Mode::Deny,
        )
        .expect("valid policy");
        assert_eq!(policy.mode, Mode::Allow);
        assert_eq!(policy.presets, [Preset::Anthropic, Preset::Npm, Preset::GithubRead]);
        assert_eq!(
            policy.rules,
            [Rule {
                host: HostPattern::parse("api.stripe.com").expect("host"),
                methods: Some(vec!["GET".into()]),
                path: PathPattern::parse("/v1/**"),
                http: false,
                action: Action::Ask,
                upload: None,
            }]
        );
    }

    #[test]
    fn outputs_are_paths_in_the_workspace() {
        let read = |paths: &str| Outputs::from_toml(&format!("[output]\npaths = [{paths}]"));
        let paths = read(r#""dist/", "./target/release/moat", "a b", "-x", ".../y""#)
            .expect("paths")
            .paths;
        assert_eq!(paths, ["dist", "target/release/moat", "a b", "-x", ".../y"]);
        for text in ["", "[output]", "[network]"] {
            assert_eq!(Outputs::from_toml(text).expect(text), Outputs::default());
        }
        for path in [
            "",
            ".",
            "./",
            "/",
            "/etc",
            "..",
            "a/../b",
            "a//b",
            "a/.",
            "~/../x",
            "dist//",
            "a\\nb",
            "\\u001b[2J",
        ] {
            let err = read(&format!("\"{path}\"")).expect_err(path).to_string();
            assert!(
                err.starts_with("output: ") && !err.contains('\u{1b}'),
                "{path:?}: {err}"
            );
        }
        let many = "\"a\",".repeat(MAX_OUTPUTS + 1);
        assert!(matches!(read(&many), Err(Error::Outputs)));
        assert!(
            Outputs::from_toml("[output]\ndir = \"/\"").is_err(),
            "the target is the user's"
        );
        // It opens nothing, so nobody has to agree to it.
        let policy = Policy::from_toml("[output]\npaths = [\"dist\"]", Mode::Deny).expect("policy");
        assert!(!policy.opens());
    }

    #[test]
    fn default_mode() {
        for (text, default, want) in [
            ("", Mode::Deny, Mode::Deny),
            ("", Mode::Ask, Mode::Ask),
            ("[network]\npresets = []", Mode::Ask, Mode::Ask),
            ("[network]\nmode = \"deny\"", Mode::Ask, Mode::Deny),
        ] {
            assert_eq!(Policy::from_toml(text, default).expect(text).mode, want, "{text:?}");
        }
    }

    #[test]
    fn errors() {
        let rule = |fields: &str| format!("[[network.rule]]\n{fields}");
        for (text, want) in [
            ("[network".into(), "policy: "),
            ("[network]\nmode = \"off\"".into(), "policy: "),
            ("[network]\npreset = [\"npm\"]".into(), "unknown field `preset`"),
            (
                "[network]\npresets = [\"nmp\"]".into(),
                "unknown preset \"nmp\" (known: anthropic, ",
            ),
            (
                "[network]\npresets = [\"anthropic\", \"anthropic:subscription\"]".into(),
                "not both",
            ),
            (
                "[network]\npresets = [\"openai:subscription\", \"npm\", \"openai\"]".into(),
                "not both",
            ),
            (rule("action = \"allow\""), "missing field `host`"),
            (rule("host = \"a.example\""), "missing field `action`"),
            (
                rule("host = \"a.example\"\naction = \"allow\"\nmethod = \"GET\""),
                "unknown field `method`",
            ),
            (
                rule("host = \"10.0.0.1\"\naction = \"allow\""),
                "\"10.0.0.1\" is not a host name",
            ),
            (rule("host = \"*\"\naction = \"allow\""), "\"*\" is not a host name"),
            (
                rule("host = \"a.example\"\nmethods = []\naction = \"allow\""),
                "at least one",
            ),
            (
                rule("host = \"a.example\"\nmethods = [\"get\"]\naction = \"allow\""),
                "at least one of GET, HEAD, ",
            ),
            (
                rule("host = \"a.example\"\nmethods = [\"GET\", \"DELTE\"]\naction = \"deny\""),
                "at least one of GET, HEAD, ",
            ),
            (
                rule("host = \"a.example\"\naction = \"allow\"\nupload = \"10\""),
                "\"10\" is not a size",
            ),
            ("[network.upload]\nnmp = \"1 MB\"".into(), "unknown preset \"nmp\""),
            ("[network.upload]\nnpm = 10".into(), "policy: "),
            ("[network.upload]\ndefault = \"much\"".into(), "\"much\" is not a size"),
            ("[Network]\nmode = \"deny\"".into(), "unknown field `Network`"),
            ("[netwrok]\nmode = \"deny\"".into(), "unknown field `netwrok`"),
            ("mode = \"deny\"".into(), "unknown field `mode`"),
            (
                "[[networks.rule]]\nhost = \"a.example\"\naction = \"deny\"".into(),
                "unknown field `networks`",
            ),
            (
                rule("host = \"a.example\"\npath = \"v1\"\naction = \"allow\""),
                "\"v1\" is not a path pattern",
            ),
        ] {
            let err = Policy::from_toml(&text, Mode::Deny).expect_err(&text).to_string();
            assert!(err.contains(want), "{text:?}: {err}");
        }
    }

    #[test]
    fn reads_a_setup() {
        let setup = |script: &str, user: Option<&str>| {
            Some(Setup {
                script: script.to_owned(),
                user: user.map(str::to_owned),
            })
        };
        for (text, want) in [
            ("", None),
            ("[network]\npresets = [\"npm\"]", None),
            ("[setup]\nscript = \"setup.sh\"", setup("setup.sh", None)),
            (
                "[setup]\nscript = \"./a b/c.sh\"\nuser = \"root\"",
                setup("a b/c.sh", Some("root")),
            ),
            ("[setup]\nscript = \"a\"\nuser = \"0:adm\"", setup("a", Some("0:adm"))),
        ] {
            assert_eq!(Setup::from_toml(text).expect(text), want, "{text:?}");
            // It says nothing about the network.
            let policy = Policy::from_toml(text, Mode::Deny).expect(text);
            assert_eq!(policy.opens(), text.contains("npm"));
        }
        let long = "x".repeat(MAX_PATH + 1);
        for script in [
            "",
            "/etc/profile",
            "../setup.sh",
            "a/../../b",
            "a//b",
            "a/",
            ".",
            "a\\u001bb",
            &long,
        ] {
            let text = format!("[setup]\nscript = \"{script}\"");
            let err = Setup::from_toml(&text).expect_err(script).to_string();
            assert!(err.contains("not the path of a file in the repository"), "{err}");
            assert!(!err.contains(char::is_control), "{err:?}");
        }
        for user in ["", ":", "root:", "a b", "-u", "a:b:c", "\\u009b"] {
            let text = format!("[setup]\nscript = \"a\"\nuser = \"{user}\"");
            let err = Setup::from_toml(&text).expect_err(user).to_string();
            assert!(err.contains("is not a user"), "{err}");
        }
        for text in [
            "[setup]",
            "[setup]\nscript = \"a\"\nscripts = \"b\"",
            "[setup]\nscript = 1",
        ] {
            assert!(Setup::from_toml(text).is_err(), "{text:?}");
            assert!(Policy::from_toml(text, Mode::Deny).is_err(), "{text:?}");
        }
    }

    #[test]
    fn reads_the_versions_of_agents() {
        let versions = |claude: Option<&str>, codex: Option<&str>| AgentVersions {
            claude: claude.map(str::to_owned),
            codex: codex.map(str::to_owned),
        };
        for (text, want) in [
            ("", versions(None, None)),
            ("[agents]", versions(None, None)),
            ("[agents]\nclaude = \"2.1.352\"", versions(Some("2.1.352"), None)),
            (
                "[agents]\nclaude = \"latest\"\ncodex = \"0.181.0-alpha.30\"",
                versions(Some("latest"), Some("0.181.0-alpha.30")),
            ),
        ] {
            assert_eq!(AgentVersions::from_toml(text).expect(text), want, "{text:?}");
            // It says nothing about the network, so nobody is asked about it.
            assert!(!Policy::from_toml(text, Mode::Deny).expect(text).opens(), "{text:?}");
        }
        for text in [
            "[agents]\ncursor = \"1.0.0\"",
            "[agents]\nclaude = 2",
            "agents = \"latest\"",
        ] {
            assert!(AgentVersions::from_toml(text).is_err(), "{text:?}");
            assert!(Policy::from_toml(text, Mode::Deny).is_err(), "{text:?}");
        }
        let err = AgentVersions::from_toml("[agents]\ncodex = \"npm:evil\\u001b\"").expect_err("not a version");
        let err = err.to_string();
        assert!(
            err.contains("neither a whole version") && !err.contains(char::is_control),
            "{err:?}"
        );
    }

    /// Everything else that npm would take after the `@`.
    #[test]
    fn a_version_is_nothing_else() {
        for version in [
            "2.1.352",
            "0.181.0-alpha.30",
            "0.180.0-linux-x64",
            "1.2.3-tar.1",
            "1.2.3-x.tar-gz.1",
            "latest",
            "alpha-linux-x64",
        ] {
            assert!(is_agent_version(version), "{version:?}");
        }
        let long = "a".repeat(65);
        for version in [
            "",
            "2",
            "2.1",
            "2.1.x",
            "^2.1.0",
            "~2.1.0",
            ">=2.1.0",
            "1.2.3 || 2.0.0",
            "*",
            "1.2.3.4",
            "1..3",
            "1.2.3-",
            "1.2.3-a..b",
            "1.2.3+build",
            "npm:evil@1.0.0",
            "npm:@evil/claude-code",
            "file:x.tgz",
            "/tmp/x",
            "./x",
            "../x",
            "~/x",
            "x.tgz",
            "1.2.3-x.tgz",
            "1.2.3-x.TAR.GZ",
            "1.2.3-x.tar",
            "1.2.3-x.tar-gz",
            "1.2.3-x.TARxGZ",
            "evil/repo",
            "github:evil/repo",
            "git+https://evil.example/x.git",
            "https://evil.example/x.tgz",
            "-g",
            "--registry=https://evil.example",
            "latest evil",
            "latest\nevil",
            "latest@evil",
            "\u{202e}latest",
            &long,
        ] {
            assert!(!is_agent_version(version), "{version:?}");
        }
    }

    #[test]
    fn an_error_does_nothing_to_the_terminal() {
        for text in [
            "\u{1b}]52;c;eA==\u{7}",
            "a = \"\u{1b}[2J\"",
            "a = '\u{202e}\u{9b}2J' x",
            "\"\\u001b[2J\" = 1",
        ] {
            let said = Policy::from_toml(text, Mode::Deny).expect_err(text).to_string();
            let harmless = |c: char| c == '\n' || (!c.is_control() && c != '\u{202e}');
            assert!(said.chars().all(harmless), "{said:?}");
        }
    }
}
