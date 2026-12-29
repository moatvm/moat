//! What comes on top of the image when a session starts: the agent, if the image does not have it, and scripts of the
//! project and of the user. The design is in `docs/setup.md`.
//!
//! All of it runs in the VM, with the network of the agent. What the policy has to allow for it is decided here, before
//! there is a VM that could have a say in it.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use moatvm_log::{Event, Log};
use moatvm_policy::{Decision, HostName, Policy, Preset, Request, RequestPath, Source, is_agent_version};
use moatvm_proto::host::{Dial, Guest};
use moatvm_proto::{Exec, Exit, printable};

use crate::attach::server::Server;
use crate::terminal::signals::Signals;
use crate::terminal::{self, Streams};
use crate::workspace;
use crate::{Error, Result};

/// What installs the agents.
pub(crate) const NPM: &str = "npm";
/// Where npm gets them from. The policy opens no other registry for it.
const REGISTRY: &str = "registry.npmjs.org";
const HELP: &str = "https://github.com/moatvm/moat/blob/main/docs/agents.md#images";

/// Installs packages for everybody in the VM, and leaves nothing else behind. Arguments: those for `npm install`.
const INSTALL: &str = r#"cache=$(mktemp -d) || exit
npm install --global --no-fund --no-audit --no-update-notifier --cache "$cache" "$@"
code=$?
rm -rf "$cache"
exit "$code""#;

/// Shows that a program starts, and its version. Arguments: the program.
const STARTS: &str = r#"command -v "$1" >/dev/null || { echo "$1 is not in the PATH" >&2; exit 1; }
exec "$1" --version"#;

/// Runs a script that is executable. A shell also takes one without a line that says what runs it. Arguments: the path.
const RUN: &str = r#"exec "$1""#;

/// Where the user's script is in the VM while it runs, and the directory for it.
const USERS_SCRIPT: &str = "/run/moat-setup/script";
const USERS_DIR: &str = "/run/moat-setup";
/// Removes a directory. Arguments: the path.
const REMOVE: &str = r#"rm -rf "$1""#;

/// Gives the workspace back to the agent after a script of somebody else. What Git has written there as root would keep the
/// agent from committing. Symlinks are not followed. Arguments: the directory, the user of the image.
const GIVE_BACK: &str = r#"chown -hR "${2:-0}" "$1""#;

/// The processor of the VM, which is that of this machine, as npm calls it.
const PROCESSOR: &str = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };
/// How long it may take to get there.
const COPY: Duration = Duration::from_secs(60);

/// Which version of an agent is installed, and who says so. The text is one that [`is_agent_version`] takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Version {
    /// Nobody has said anything.
    Default(&'static str),
    /// `[agents]` in `moat.toml`.
    Project(String),
    /// `--agent-version`
    User(String),
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default(version) => f.write_str(version),
            Self::Project(version) | Self::User(version) => f.write_str(version),
        }
    }
}

/// How an agent gets into a VM whose image does not have it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Install {
    /// What the agent is called in the `PATH`.
    pub program: &'static str,
    /// The scope of its package on npm, without the `@`, and the name.
    scope: &'static str,
    name: &'static str,
    /// The version, or the tag of one.
    version: Version,
    /// Whether the package has a script of its own, without which it does not work.
    has_script: bool,
    /// Whether the program is in packages of their own, one for each platform, such as `claude-code-linux-x64`. Codex has
    /// them as versions of the same package.
    has_platforms: bool,
}

impl Install {
    pub const CLAUDE: Self = Self {
        program: "claude",
        scope: "anthropic-ai",
        name: "claude-code",
        version: Version::Default("latest"),
        has_script: true,
        has_platforms: true,
    };
    pub const CODEX: Self = Self {
        program: "codex",
        scope: "openai",
        name: "codex",
        version: Version::Default("latest"),
        has_script: false,
        has_platforms: false,
    };
    /// All programs that an image can have already.
    const ALL: [Self; 2] = [Self::CLAUDE, Self::CODEX];

    /// The programs that decide what has to be done, for the store of the images.
    pub(crate) fn programs() -> Vec<&'static str> {
        Self::ALL.iter().map(|install| install.program).chain([NPM]).collect()
    }

    /// Installs this version instead. It is checked again here, because npm would take much more than a version.
    pub fn set_version(&mut self, version: Version) -> Result<()> {
        let text = version.to_string();
        if !is_agent_version(&text) {
            return Err(Error::Invalid(format!(
                "{text:?} is no version of {}: it takes a whole one such as 1.2.3, or a tag such as latest",
                self.program
            )));
        }
        self.version = version;
        Ok(())
    }

    /// What to do about a version if the image has the agent, which then is the one that runs. The project's is for
    /// whoever has no agent in the image, so it is left out, which the text says. The user's cannot be left out.
    pub(crate) fn is_in_the_image(&self) -> Result<Option<String>> {
        let program = self.program;
        match &self.version {
            Version::Default(_) => Ok(None),
            Version::Project(version) => Ok(Some(format!(
                "this image has its own {program}, so {version} from moat.toml is not installed"
            ))),
            Version::User(version) => Err(Error::Invalid(format!(
                "--agent-version {version}: this image has its own {program}, and Moat installs none over it. Leave out \
                 --agent-version, or use an image without {program}"
            ))),
        }
    }

    /// The arguments for [`INSTALL`].
    fn arguments(&self) -> Vec<String> {
        let mut arguments = vec![
            format!("--registry=https://{REGISTRY}/"),
            // An image can have another one for the scope.
            format!("--@{}:registry=https://{REGISTRY}/", self.scope),
        ];
        if self.has_script {
            // npm 12 and newer leave it out otherwise, and do not fail.
            arguments.push(format!("--allow-scripts=@{}/{}", self.scope, self.name));
        }
        arguments.push(self.to_string());
        arguments
    }

    /// What shows whether the agent works, as its user.
    fn check(&self, agent: &Exec) -> Exec {
        Exec {
            args: ["sh", "-c", STARTS, "moat", self.program].map(str::to_owned).to_vec(),
            cwd: "/".to_owned(),
            tty: None,
            ..agent.clone()
        }
    }

    /// Makes `policy` allow what this needs, or says why it cannot be installed. `has` says which programs the image
    /// has, and `asks` whether there is somebody to ask. Returns whether the policy allows more than before.
    pub(crate) fn open(&self, has: impl Fn(&str) -> bool, policy: &mut Policy, asks: bool) -> Result<bool> {
        let program = self.program;
        if !has(NPM) {
            return Err(Error::Invalid(format!(
                "this image has no {program}, and no npm with which Moat could install it in the VM. Use an image that \
                 has one of them: {HELP}"
            )));
        }
        let opens = !policy.presets.contains(&Preset::Npm);
        if opens {
            policy.presets.push(Preset::Npm);
        }
        let denied = |why: String| {
            Err(Error::Invalid(format!(
                "this image has no {program}, and Moat cannot install it in the VM: that needs to read packages from \
                 {REGISTRY}, and {why}. Change the rule, or use an image that has {program}: {HELP}"
            )))
        };
        if let Err(why) = readable(policy, asks, self.scope, self.name) {
            return denied(why);
        }
        if self.has_platforms {
            // Which C library the image has only npm finds out, so it is enough if one of them can be read. npm does not
            // fail without the right one, but the agent does not start.
            let of_platform = |end: &str| format!("{}-linux-{PROCESSOR}{end}", self.name);
            let [gnu, musl] = ["", "-musl"].map(|end| readable(policy, asks, self.scope, &of_platform(end)));
            if let (Err(why), Err(_)) = (gnu, musl) {
                return denied(why);
            }
        }
        Ok(opens)
    }
}

/// Whether npm may read this package: what is in it, and the package itself. The error says why not. Rules of the user come
/// before the preset.
fn readable(policy: &Policy, asks: bool, scope: &str, name: &str) -> std::result::Result<(), String> {
    for path in [
        format!("/@{scope}/{name}"),
        format!("/@{scope}/{name}/-/{name}-1.0.0.tgz"),
    ] {
        let (Some(host), Some(path)) = (HostName::parse(REGISTRY), RequestPath::parse(&path)) else {
            continue;
        };
        let decision = policy.decide(&Request {
            host: &host,
            encrypted: true,
            method: "GET",
            path: &path,
            query: None,
        });
        match decision {
            Decision::Allow(_) => {}
            Decision::Ask(_) if asks => {}
            Decision::Ask(by) => {
                return Err(format!(
                    "{} asks about it, and nobody can be asked without a terminal",
                    Rule(by)
                ));
            }
            Decision::Deny(by) => return Err(format!("{} denies @{scope}/{name}", Rule(by))),
        }
    }
    Ok(())
}

/// What npm is told to install.
impl fmt::Display for Install {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "@{}/{}@{}", self.scope, self.name, self.version)
    }
}

/// What has decided, for whoever has written it.
struct Rule(Source);

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Source::Rule(index) => write!(f, "rule {} of the policy", index + 1),
            Source::Preset(_) | Source::Mode => f.write_str("the policy"),
        }
    }
}

/// A script that runs in the VM before the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    pub origin: Origin,
    /// Who runs it. `None`: the user of the image.
    pub user: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// A file of the repository, with its path there. It is run as it was committed.
    Project(String),
    /// A file of the user's, with its name and what is in it.
    Host { name: String, content: Vec<u8> },
}

/// One after the other these prepare the VM.
#[derive(Clone, Debug)]
pub(crate) enum Step {
    Install {
        install: Install,
        /// Whether the policy allows more because of it.
        opens: bool,
    },
    Script(Script),
}

/// The step for the log and for messages.
impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Install { install, .. } => write!(f, "npm install --global {install}"),
            Self::Script(Script { origin, .. }) => match origin {
                Origin::Project(path) => f.write_str(&printable(path)),
                Origin::Host { name, .. } => write!(f, "--setup {}", printable(name)),
            },
        }
    }
}

impl Step {
    /// What the user has to know before it runs.
    fn announcement(&self) -> String {
        match self {
            Self::Install { install, opens } => {
                let mut text = format!(
                    "This image has no {}. Installing {install} in the VM, for this session only.",
                    install.program
                );
                if *opens {
                    text += &format!("\nThe session may read packages from {REGISTRY} for that.");
                }
                text + &format!("\nTo skip this, use an image that has it: {HELP}")
            }
            Self::Script(Script { origin, user }) => {
                let user = user.as_ref().map_or_default(|user| format!(" as {}", printable(user)));
                let script = match origin {
                    Origin::Project(path) => format!("the project's setup script {}", printable(path)),
                    Origin::Host { name, .. } => format!("your setup script {}", printable(name)),
                };
                format!("running {script} in the VM{user}")
            }
        }
    }

    /// The program for the VM. `agent` is how the agent runs there: in the workspace.
    fn exec(&self, agent: &Exec) -> Exec {
        let shell = |script: &str, args: Vec<String>| {
            let words = ["sh", "-c", script, "moat"].into_iter().map(str::to_owned);
            words.chain(args).collect()
        };
        let (args, user, cwd) = match self {
            // For everybody, wherever npm puts that. Not in the workspace, where the repository could tell it something.
            Self::Install { install, .. } => (shell(INSTALL, install.arguments()), Some("0:0"), "/"),
            Self::Script(Script { origin, user }) => {
                let path = match origin {
                    Origin::Project(path) => format!("{}/{path}", agent.cwd),
                    Origin::Host { .. } => USERS_SCRIPT.to_owned(),
                };
                (shell(RUN, vec![path]), user.as_deref(), agent.cwd.as_str())
            }
        };
        let mut exec = Exec {
            args,
            cwd: cwd.to_owned(),
            tty: None,
            ..agent.clone()
        };
        if let Some(user) = user {
            user.clone_into(&mut exec.user);
            // That of the image's user. The guest knows the right one.
            exec.env.remove("HOME");
        }
        exec
    }
}

/// Runs the steps one after the other. If this fails the agent must not start.
pub(crate) fn run<D: Dial + Send + Sync + 'static>(
    steps: &[Step],
    agent: &Exec,
    server: &Server,
    guest: &Arc<Guest<D>>,
    signals: &Signals,
    log: &Log,
) -> Result<()> {
    // Runs a program of the step, and fails if the session was stopped meanwhile, whatever has become of the program.
    let run = |step: &Step, exec: &Exec, last: bool| {
        let result = if server.has_terminal() {
            server.run_step(guest, exec, signals)
        } else {
            server.runs();
            terminal::attach(guest, exec, signals, Streams::Aside)
        };
        let stopped = signals.pause();
        let code = result.as_ref().ok().map(|exit| exit.code);
        if last || stopped || code != Some(0) {
            // As at the end of a session: what has happened does not change if this cannot be written.
            let _ = log.record(&Event::Setup {
                step: &step.to_string(),
                exit: code,
            });
        }
        if stopped {
            return Err(Error::Guest(format!(
                "the session was stopped during its setup ({step}), so the agent was not started"
            )));
        }
        match result.map_err(|e| Error::Guest(format!("setup: {step}: {e}")))? {
            Exit { code: INTERRUPTED, .. } => Err(Error::Guest(format!(
                "setup: {step} was interrupted, so the session ends and the agent was not started"
            ))),
            Exit { code, .. } => Ok(code),
        }
    };
    for step in steps {
        server.announce(&step.announcement());
        let exec = step.exec(agent);
        let failed = |code| {
            Err(Error::Guest(format!(
                "setup: {step} has failed with exit code {code}, so the session ends and the agent was not started"
            )))
        };
        match step {
            Step::Install { install, .. } => {
                match run(step, &exec, false)? {
                    0 => {}
                    code => return failed(code),
                }
                // On the terminal as well, so that the user can end it if it hangs.
                if run(step, &install.check(agent), true)? != 0 {
                    return Err(Error::Guest(format!(
                        "npm has installed {install}, but {} does not start in this image, so the session ends",
                        install.program
                    )));
                }
            }
            Step::Script(Script { origin, user }) => {
                if let Origin::Host { content, .. } = origin {
                    guest
                        .put_file(USERS_SCRIPT, 0o700, &exec.user, content.as_slice(), COPY)
                        .map_err(|e| Error::Guest(format!("copy the script of {step} into the VM: {e}")))?;
                }
                match run(step, &exec, true)? {
                    0 => {}
                    code => return failed(code),
                }
                if matches!(origin, Origin::Host { .. }) {
                    // It is nothing for the agent to read.
                    workspace::prepare(guest, &Exec::default(), REMOVE, &[USERS_DIR])?;
                }
                if user.is_some() {
                    workspace::prepare(guest, &Exec::default(), GIVE_BACK, &[&agent.cwd, &agent.user])?;
                }
            }
        }
    }
    Ok(())
}

/// What a shell exits with when it was ended with Ctrl-C.
const INTERRUPTED: u8 = 130;

#[cfg(test)]
mod tests {
    use moatvm_policy::Mode;

    use super::*;
    use crate::workspace::GUEST_DIR;

    fn policy(text: &str, mode: Mode) -> Policy {
        Policy::from_toml(text, mode).expect(text)
    }

    #[test]
    fn what_the_policy_has_to_allow() {
        let everything = |_: &str| true;
        let rule = |more: &str| format!("[[network.rule]]\nhost = \"registry.npmjs.org\"\n{more}\n");
        for (text, asks, want) in [
            // It cannot work without, so nobody is asked.
            (String::new(), false, Ok(true)),
            ("[network]\npresets = [\"npm\"]".to_owned(), false, Ok(false)),
            ("[network]\nmode = \"allow\"".to_owned(), false, Ok(true)),
            (rule("action = \"allow\""), false, Ok(true)),
            // About something else.
            (rule("action = \"deny\"\nmethods = [\"PUT\"]"), false, Ok(true)),
            (rule("action = \"deny\"\npath = \"/left-pad/**\""), false, Ok(true)),
            (
                rule("action = \"deny\""),
                true,
                Err("rule 1 of the policy denies @anthropic-ai/claude-code"),
            ),
            (
                rule("action = \"deny\"\npath = \"/@anthropic-ai/claude-code/**\""),
                true,
                Err("rule 1 of the policy denies @anthropic-ai/claude-code"),
            ),
            // The program is in packages of its own, without which npm would not even fail.
            (
                format!(
                    "{}{}{}",
                    rule("action = \"allow\"\npath = \"/@anthropic-ai/claude-code\""),
                    rule("action = \"allow\"\npath = \"/@anthropic-ai/claude-code/**\""),
                    rule("action = \"deny\"")
                ),
                true,
                Err("rule 3 of the policy denies @anthropic-ai/claude-code-linux-"),
            ),
            (
                format!(
                    "{}{}",
                    rule("action = \"deny\"\npath = \"/@anthropic-ai/claude-code-linux-x64-musl\""),
                    rule("action = \"deny\"\npath = \"/@anthropic-ai/claude-code-linux-arm64-musl\"")
                ),
                false,
                Ok(true),
            ),
            (rule("action = \"ask\""), true, Ok(true)),
            (rule("action = \"ask\""), false, Err("nobody can be asked")),
        ] {
            let mut policy = policy(&text, Mode::Deny);
            let got = Install::CLAUDE.open(everything, &mut policy, asks);
            match want {
                Ok(opens) => {
                    assert_eq!(got.expect(&text), opens, "{text}");
                    let npm = policy.presets.iter().filter(|preset| **preset == Preset::Npm).count();
                    assert_eq!(npm, 1, "{text}");
                }
                Err(why) => {
                    let err = got.expect_err(&text).to_string();
                    assert!(err.contains(why) && err.contains("has claude: https://"), "{err}");
                }
            }
        }
        let err = Install::CODEX.open(|program| program == "codex", &mut Policy::default(), true);
        let err = err.expect_err("no npm").to_string();
        assert!(err.contains("no codex, and no npm"), "{err}");
    }

    /// Reading is all that is open, in every mode.
    #[test]
    fn nothing_can_be_published() {
        for mode in [Mode::Deny, Mode::Ask, Mode::Allow] {
            let mut policy = policy("", mode);
            Install::CODEX.open(|_| true, &mut policy, true).expect("open");
            for (method, allowed) in [("GET", true), ("PUT", false), ("POST", false), ("DELETE", false)] {
                let decision = policy.decide(&Request {
                    host: &HostName::parse(REGISTRY).expect("host"),
                    encrypted: true,
                    method,
                    path: &RequestPath::parse("/@openai%2fcodex").expect("path"),
                    query: None,
                });
                assert_eq!(matches!(decision, Decision::Allow(_)), allowed, "{mode:?} {method}");
            }
        }
    }

    #[test]
    fn who_runs_what() {
        let agent = Exec {
            args: vec!["claude".to_owned()],
            env: [("HOME", "/home/agent"), ("PATH", "/bin")]
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .into(),
            cwd: GUEST_DIR.to_owned(),
            user: "agent".to_owned(),
            tty: None,
        };
        let script = |origin, user: Option<&str>| {
            Step::Script(Script {
                origin,
                user: user.map(str::to_owned),
            })
        };
        let host = || Origin::Host {
            name: "my.sh".to_owned(),
            content: Vec::new(),
        };
        for (step, last, user, cwd, home) in [
            (
                Step::Install {
                    install: Install::CLAUDE,
                    opens: true,
                },
                "@anthropic-ai/claude-code@latest",
                "0:0",
                "/",
                None,
            ),
            (
                script(Origin::Project("a/b.sh".to_owned()), None),
                "/work/a/b.sh",
                "agent",
                "/work",
                Some("/home/agent"),
            ),
            (script(host(), Some("root")), USERS_SCRIPT, "root", "/work", None),
        ] {
            let exec = step.exec(&agent);
            assert_eq!(exec.args.last().map(String::as_str), Some(last));
            assert_eq!((exec.user.as_str(), exec.cwd.as_str()), (user, cwd), "{step}");
            assert_eq!(exec.env.get("HOME").map(String::as_str), home, "{step}");
            assert_eq!(exec.env["PATH"], "/bin");
        }
        assert_eq!(script(host(), None).to_string(), "--setup my.sh");
    }

    /// npm 12 and newer leave scripts out, and it still counts as a success.
    #[test]
    fn npm_gets_the_package_from_its_registry_and_may_run_its_script() {
        let claude = Install::CLAUDE.arguments();
        assert!(claude.contains(&"--allow-scripts=@anthropic-ai/claude-code".to_owned()));
        assert!(claude.contains(&"--@anthropic-ai:registry=https://registry.npmjs.org/".to_owned()));
        let codex = Install::CODEX.arguments();
        assert!(!codex.iter().any(|argument| argument.contains("scripts")), "{codex:?}");
    }

    #[test]
    fn another_version_can_be_installed() {
        let mut codex = Install::CODEX;
        codex
            .set_version(Version::Project("0.179.0".to_owned()))
            .expect("a version");
        assert_eq!(
            codex.arguments().last().map(String::as_str),
            Some("@openai/codex@0.179.0")
        );
        // Whoever has read it, npm gets nothing but a version.
        for version in ["npm:evil@1.0.0", "https://evil.example/x.tgz", "^1.0.0", "--global", ""] {
            for version in [Version::Project(version.to_owned()), Version::User(version.to_owned())] {
                codex.set_version(version.clone()).expect_err("no version");
                assert_eq!(codex.to_string(), "@openai/codex@0.179.0", "{version:?}");
            }
        }
    }

    #[test]
    fn a_version_for_an_agent_that_is_in_the_image() {
        let mut claude = Install::CLAUDE;
        assert_eq!(claude.is_in_the_image().ok(), Some(None));
        claude
            .set_version(Version::Project("2.1.0".to_owned()))
            .expect("a version");
        let said = claude.is_in_the_image().expect("goes on").expect("a notice");
        assert!(said.contains("2.1.0 from moat.toml is not installed"), "{said}");
        claude
            .set_version(Version::User("2.1.0".to_owned()))
            .expect("a version");
        let err = claude.is_in_the_image().expect_err("cannot be done").to_string();
        assert!(
            err.contains("--agent-version 2.1.0") && err.contains("its own claude"),
            "{err}"
        );
    }

    #[test]
    fn the_user_is_told_what_happens_and_why() {
        let text = |opens| {
            Step::Install {
                install: Install::CLAUDE,
                opens,
            }
            .announcement()
        };
        assert_eq!(
            text(true),
            "This image has no claude. Installing @anthropic-ai/claude-code@latest in the VM, for this session only.\n\
             The session may read packages from registry.npmjs.org for that.\n\
             To skip this, use an image that has it: https://github.com/moatvm/moat/blob/main/docs/agents.md#images"
        );
        assert_eq!(text(false).lines().count(), 2, "that was allowed before");
    }
}
