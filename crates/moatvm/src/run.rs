//! `moat run`: reads the policy and the credentials, and starts a session with them.

use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use moatvm_policy::{AgentVersions, HostName, HostPattern, Mode, Outputs, Policy, Preset, Setup};
use moatvm_session::agent::{self, Access, Agent, Provider};
use moatvm_session::output::Wanted;
use moatvm_session::setup::{Origin, Script, Version};
use moatvm_session::sign_ins::SignIn;
use moatvm_session::tell::{self, Look, Style};
use moatvm_session::{
    BASE_IMAGE, Error, Imported, Label, Machine, Progress, Repository, Server, Session, Spec, User, Viewed, client,
    dir_from_env, hide_memory, printable,
};
use serde::{Deserialize, Serialize};

use crate::ask::can_ask;
use crate::cli::{EXIT_MOAT, EXIT_OK};
use crate::sessions::key;
use crate::{outputs, sign_ins, trust};

/// What `moat run` runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Program {
    #[default]
    Claude,
    Codex,
    Shell,
    /// The first of the arguments.
    Command,
}

impl Program {
    /// Who runs its model.
    pub fn provider(self) -> Option<Provider> {
        match self {
            Self::Claude => Some(Provider::Anthropic),
            Self::Codex => Some(Provider::OpenAi),
            Self::Shell | Self::Command => None,
        }
    }
}

/// `--secret NAME=HOST:HEADER`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretArg {
    /// The variable, here and in the VM.
    pub name: String,
    pub host: String,
    pub header: Option<String>,
}

/// The arguments of `moat run`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunArgs {
    pub program: Program,
    /// Names of presets, on top of those in `moat.toml`.
    pub presets: Vec<String>,
    /// Hosts where everything is allowed.
    pub allowed: Vec<String>,
    pub secrets: Vec<SecretArg>,
    pub image: Option<String>,
    pub subscription: bool,
    /// Whether to use `moat.toml` without asking the user.
    pub trust_policy: bool,
    /// A file with a script that runs in the VM before the program, and who runs it there.
    pub setup: Option<String>,
    pub setup_user: Option<String>,
    /// Which version of the agent to install, instead of the one in `moat.toml`.
    pub agent_version: Option<String>,
    /// What comes back besides the commits, on top of what `moat.toml` names.
    pub out: Vec<String>,
    /// Where that goes, and how much it may be.
    pub out_dir: Option<String>,
    pub out_max: Option<u64>,
    /// The commit to start from, if not `HEAD`.
    pub rev: Option<String>,
    /// What the user calls the session.
    pub name: Option<Label>,
    /// Only start it, and return when it runs.
    pub detach: bool,
    /// For the program.
    pub args: Vec<String>,
}

/// The name of the command with which `moat` starts itself again, as the process a session runs in.
pub const SESSION_PROCESS: &str = "session-process";

/// What the session process gets from `moat run`.
#[derive(Serialize, Deserialize)]
struct Request {
    args: RunArgs,
    values: Values,
    /// The text of `moat.toml` that the user has agreed to.
    policy: Option<String>,
    /// The one the user wants to be kept.
    sign_in: Option<SignIn>,
}

/// The credentials. They are not in the environment and not among the arguments of the session process, where other
/// programs could see them.
#[derive(Serialize, Deserialize)]
struct Values {
    api_key: Option<String>,
    /// For the secrets among the arguments, in their order.
    secrets: Vec<String>,
}

impl Values {
    fn from_env(args: &RunArgs) -> Result<Self, Error> {
        let secrets = args.secrets.iter().map(|secret| {
            let value = std::env::var(&secret.name).ok().filter(|value| !value.is_empty());
            value.ok_or_else(|| Error::Invalid(format!("--secret {0}: {0} is not set, or no text", secret.name)))
        });
        Ok(Self {
            secrets: secrets.collect::<Result<_, _>>()?,
            api_key: args
                .program
                .provider()
                .and_then(|provider| std::env::var(provider.key_variable()).ok()),
        })
    }
}

/// Runs a session and returns the exit code of the program. If it is only started, its name goes to `out`.
pub fn run(mut args: RunArgs, out: &mut dyn Write) -> Result<u8, Error> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(Error::Invalid("microVMs run only on Linux and macOS".to_owned()));
    }
    // Behind sudo this also gives up root, which nothing here needs.
    let user = User::current()?;
    hide_credentials()?;
    let values = Values::from_env(&args)?;
    // Before there is a session, so that nothing of the file counts before the user has seen it.
    let (repository, state) = (repository(user.clone(), args.rev.as_deref())?, user.state()?);
    if args.rev.is_some() {
        // What the name stands for can change, and the user has looked at this one.
        args.rev = Some(repository.base().to_owned());
    }
    if can_ask() {
        greet(&args, &repository);
    }
    let policy = trust::policy_file(&repository, &state, args.trust_policy)?;
    let wanted = with_a_subscription(&args, policy.as_deref())?;
    let sign_in = wanted.map(|provider| sign_ins::kept(&repository, provider, &state));
    let sign_in = sign_in.transpose()?.flatten();
    let detach = args.detach;
    if moatvm_session::interactive() || detach {
        // The session gets a process of its own, so that it can go on without this terminal.
        let key = key()?;
        let program = std::env::current_exe().map_err(|e| Error::Invalid(format!("find this program: {e}")))?;
        let mut command = Command::new(program);
        command.arg(SESSION_PROCESS);
        for provider in [Provider::Anthropic, Provider::OpenAi] {
            command.env_remove(provider.key_variable());
        }
        for secret in &args.secrets {
            command.env_remove(&secret.name);
        }
        let request = Request {
            args,
            values,
            policy,
            sign_in,
        };
        if !detach {
            return client::start(command, key, request).map(Viewed::code);
        }
        let (viewed, name) = client::start_detached(command, request)?;
        if let Some(name) = name {
            writeln!(out, "{name}").map_err(|source| Error::Io {
                what: format!("write which session runs, which is {name}"),
                source,
            })?;
        }
        return Ok(viewed.code());
    }
    let server = Arc::new(Server::foreground());
    let request = Request {
        args,
        values,
        policy,
        sign_in,
    };
    let code = finish(&server, session(request, &server));
    Ok(code)
}

/// Says what starts, and where. Not on a terminal where every line starts with `moat:`.
fn greet(args: &RunArgs, repository: &Repository) {
    let Some(style) = Style::of_stderr() else { return };
    let program = match args.program {
        Program::Claude => "Claude Code",
        Program::Codex => "Codex",
        Program::Shell => "a shell",
        Program::Command => args.args.first().map_or("a program", String::as_str),
    };
    let name = repository.root().file_name().unwrap_or_default().to_string_lossy();
    let what = format!("{} in {}", printable(program), printable(&name));
    // Behind `  Moat  `.
    let what = tell::cut(&what, tell::size().1.saturating_sub(9));
    tell::write(&format!("\n  {}  {what}\n\n", style.paint(Look::Strong, "Moat")));
}

/// Whose subscription the program will use, if any. `file` is the text of `moat.toml`.
fn with_a_subscription(args: &RunArgs, file: Option<&str>) -> Result<Option<Provider>, Error> {
    let presets = presets(&args.presets)?;
    let provider = args.program.provider();
    Ok(provider.filter(|provider| args.subscription || provider.wants_subscription(file, &presets)))
}

/// Keeps the credentials from other programs of the user. This comes before this process has them, or as soon as it can.
fn hide_credentials() -> Result<(), Error> {
    hide_memory().map_err(|e| Error::Invalid(format!("protect the credentials: {e}")))
}

/// The process a session runs in. Its standard input is the connection to `moat run`.
pub fn session_process() -> Result<u8, Error> {
    hide_credentials()?;
    let (server, request) = Server::background()?;
    let server = Arc::new(server);
    Ok(finish(&server, session(request, &server)))
}

/// The process that is the network of a VM on macOS.
pub fn network_process() -> Result<u8, Error> {
    moatvm_session::network_process()
        .map(|()| EXIT_OK)
        .map_err(Error::Invalid)
}

/// Tells everybody how the session has ended.
fn finish(server: &Server, result: Result<u8, Error>) -> u8 {
    let code = result.unwrap_or_else(|err| {
        server.fail(&err.to_string());
        EXIT_MOAT
    });
    server.end(code);
    code
}

/// The repository that this directory is in.
fn repository(user: User, rev: Option<&str>) -> Result<Repository, Error> {
    let dir = std::env::current_dir().map_err(|e| Error::Invalid(format!("the current directory: {e}")))?;
    Repository::open_at(&dir, user, rev)
}

/// Runs the session. `moat.toml` is not read again.
fn session(request: Request, server: &Arc<Server>) -> Result<u8, Error> {
    let Request {
        args,
        values,
        policy: file,
        sign_in,
    } = request;
    let say = |text: &str| server.say(text);
    let user = User::current()?;
    let machine = machine(&user)?;
    let repository = repository(user, args.rev.as_deref())?;
    let outputs = wanted(&args, file.as_deref())?;

    let presets = presets(&args.presets)?;
    let hosts = allowed(&args.allowed)?;
    let access = match args.program.provider() {
        Some(provider) => {
            let subscription = with_a_subscription(&args, file.as_deref())?.is_some();
            Some((provider, access(provider, subscription, values.api_key)?))
        }
        None => None,
    };
    let interactive = server.has_terminal();
    // Without a terminal there is nobody to ask.
    let mode = if interactive { Mode::Ask } else { Mode::Deny };
    let model = access.as_ref().map(|(provider, access)| (*provider, access));
    let policy = agent::policy(file.as_deref(), &presets, &hosts, mode, model)?;
    let image = args.image.as_deref().unwrap_or(BASE_IMAGE).parse()?;
    let mut agent = match (args.program, model) {
        (Program::Claude, Some((_, access))) => Agent::claude(args.args, access)?,
        (Program::Codex, Some((_, access))) => Agent::codex(args.args, access)?,
        (Program::Shell, _) => Agent::shell(args.args),
        _ => Agent::command(args.args),
    };
    if let Some(install) = &mut agent.install
        && let Some(version) = agent_version(args.program, args.agent_version, file.as_deref())?
    {
        install.set_version(version)?;
    }
    for (secret, value) in args.secrets.iter().zip(&values.secrets) {
        let host = HostName::parse(&secret.host)
            .ok_or_else(|| Error::Invalid(format!("--secret {}: not the name of a host", secret.name)))?;
        agent.add_secret(&secret.name, &host, secret.header.as_deref(), value)?;
        // Without somebody to ask, only a rule or a preset opens a host in the mode `ask`.
        let mode = match policy.mode {
            Mode::Ask if !interactive => Mode::Deny,
            mode => mode,
        };
        if !(Policy { mode, ..policy.clone() }).resolves(&host) {
            // Not if a rule in the file denies all of it: those come first.
            let more: Vec<_> = hosts.iter().cloned().chain(HostPattern::parse(&secret.host)).collect();
            let hint = if agent::policy(file.as_deref(), &presets, &more, mode, model)?.resolves(&host) {
                format!("--allow {} would", secret.host)
            } else {
                "a rule in moat.toml denies it".to_owned()
            };
            say(&format!(
                "the policy allows nothing at {}, which {} is for ({hint})",
                secret.host, secret.name
            ));
        }
    }

    let mut scripts = Vec::new();
    let project = Setup::from_toml(file.as_deref().unwrap_or_default());
    if let Some(Setup { script, user }) = project.map_err(|e| Error::Invalid(format!("moat.toml: {e}")))? {
        let origin = Origin::Project(script);
        scripts.push(Script { origin, user });
    }
    if let Some(path) = &args.setup {
        let origin = read_script(Path::new(path)).map_err(|e| Error::Invalid(format!("--setup {path}: {e}")))?;
        let user = args.setup_user;
        scripts.push(Script { origin, user });
    }

    if args.rev.is_some() {
        say(&format!(
            "this session starts from the commit {}. moat.toml is that of your checkout",
            repository.base()
        ));
    } else if repository.dirty {
        say("there are uncommitted changes, and the agent does not get them: it starts from the last commit");
    }
    for provider in Provider::with_a_subscription(&policy) {
        say(&format!(
            "with a subscription the agent can also send data to another account at {provider} (docs/threat-model.md)"
        ));
    }
    let spec = Spec {
        label: args.name,
        image,
        agent,
        policy,
        repository,
        scripts,
        sign_in,
        outputs,
    };
    // Between the steps there is only something to see for a person.
    let watched = interactive || io::stderr().is_terminal();
    let mut session = Session::start(&machine, spec, server, &|progress| match progress {
        Progress::Step(text) if watched => server.step(text),
        Progress::Note(text) if watched => say(text),
        _ => {}
    })?;
    server.step_done();
    say(&format!(
        "session {}, log in {}",
        session.branch(),
        session.log().display()
    ));
    session = session.set_up()?;
    let ended = session.run();
    // Also when the connection to the agent broke: what it has done so far may still be there.
    let outcome = session.finish()?;
    match &outcome.result {
        Ok(Some(result)) => say(&describe(result)),
        Ok(None) => say("the agent has not changed anything"),
        // Said last, so that it is not missed. What did come back is there all the same.
        Err(_) => {}
    }
    for what in &outcome.left_behind {
        say(what);
    }
    let complete = match outcome.outputs {
        None => true,
        Some(Ok(unpacked)) => {
            for line in outputs::describe(&unpacked) {
                say(&line);
            }
            outputs::is_complete(&unpacked, &args.out)
        }
        Some(Err(e)) => {
            say(&e.to_string());
            args.out.is_empty()
        }
    };
    outcome.result?;
    outcome.ended?;
    let exit = ended?;
    Ok(match exit.code {
        0 if complete => EXIT_OK,
        0 => EXIT_MOAT,
        code => code,
    })
}

/// The files that shall come back: those of the user, and those that the project names in `file`, the text of `moat.toml`.
fn wanted(args: &RunArgs, file: Option<&str>) -> Result<Option<Wanted>, Error> {
    let project = Outputs::from_toml(file.unwrap_or_default());
    let project = project.map_err(|e| Error::Invalid(format!("moat.toml: {e}")))?;
    let paths: Vec<_> = args.out.iter().cloned().chain(project.paths).collect();
    if paths.is_empty() {
        if args.out_dir.is_some() || args.out_max.is_some() {
            return Err(Error::Invalid(
                "--out-dir and --out-max are for files that come back, but neither --out nor moat.toml names any"
                    .to_owned(),
            ));
        }
        return Ok(None);
    }
    Wanted::new(paths, args.out_dir.as_ref().map(PathBuf::from), args.out_max).map(Some)
}

/// Which version of the agent somebody wants: the user, or else the project in `file`, the text of `moat.toml`.
fn agent_version(program: Program, asked: Option<String>, file: Option<&str>) -> Result<Option<Version>, Error> {
    let versions = AgentVersions::from_toml(file.unwrap_or_default());
    let AgentVersions { claude, codex } = versions.map_err(|e| Error::Invalid(format!("moat.toml: {e}")))?;
    let project = match program {
        Program::Claude => claude,
        Program::Codex => codex,
        Program::Shell | Program::Command => None,
    };
    Ok(asked.map(Version::User).or(project.map(Version::Project)))
}

/// The most that a script may have.
const MAX_SCRIPT: u64 = 1 << 20;

/// Reads the user's own setup script.
fn read_script(path: &Path) -> io::Result<Origin> {
    // Opening a pipe would wait for somebody who writes to it.
    if !path.metadata()?.is_file() {
        return Err(io::Error::other("not an ordinary file"));
    }
    let mut content = Vec::new();
    File::open(path)?.take(MAX_SCRIPT + 1).read_to_end(&mut content)?;
    if content.len() as u64 > MAX_SCRIPT {
        return Err(io::Error::other("larger than 1 MiB"));
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    Ok(Origin::Host { name, content })
}

/// The commits of a session in words, and how to look at them. Whoever has made them must not be able to hide anything
/// from that command: `git log -p` shows nothing of what a merge has changed by itself, and a tag that came with the
/// repository can have the name of a commit that is cut short, but not that of a whole one.
pub fn describe(result: &Imported) -> String {
    let Imported {
        base,
        branch,
        commits,
        unchanged,
        ..
    } = result;
    // `base` is not HEAD: the session can have started from another commit.
    let what = if *commits == 1 { "commit" } else { "commits" };
    let nothing_new = if *unchanged { ", as before" } else { "" };
    format!(
        "{commits} {what} on the branch {branch}{nothing_new}. Review them before you use them: git diff {base} {branch}"
    )
}

/// Where the parts and the state are. `make dist` lays out the first.
fn machine(user: &User) -> Result<Machine, Error> {
    let program = std::env::current_exe().map_err(|e| Error::Invalid(format!("find this program: {e}")))?;
    let parts = match dir_from_env("MOAT_LIB_DIR")? {
        Some(dir) => dir,
        None => {
            let prefix = program.parent().and_then(|dir| dir.parent());
            prefix.map_or_default(|dir| dir.join("lib/moat"))
        }
    };
    if !parts.is_dir() {
        let kernel = if cfg!(target_os = "macos") { "vmlinux, " } else { "" };
        return Err(Error::Invalid(format!(
            "{} does not exist: it should have {kernel}mke2fs and moat-init (make dist, or set \
             MOAT_LIB_DIR)",
            parts.display()
        )));
    }
    Ok(Machine {
        state: user.state()?,
        parts,
        #[cfg(not(target_os = "macos"))]
        service: moatvm_vmd::SOCKET.into(),
        #[cfg(target_os = "macos")]
        program,
    })
}

fn presets(names: &[String]) -> Result<Vec<Preset>, Error> {
    names
        .iter()
        .map(|name| {
            Preset::parse(name).ok_or_else(|| {
                let known: Vec<_> = Preset::ALL.iter().map(|preset| preset.name()).collect();
                Error::Invalid(format!("no preset is called '{name}'. There are {}", known.join(", ")))
            })
        })
        .collect()
}

fn allowed(hosts: &[String]) -> Result<Vec<HostPattern>, Error> {
    let parse = |host: &String| {
        HostPattern::parse(host).ok_or_else(|| {
            Error::Invalid(format!(
                "--allow {host}: neither the name of a host nor such as *.example.com"
            ))
        })
    };
    hosts.iter().map(parse).collect()
}

fn access(provider: Provider, subscription: bool, key: Option<String>) -> Result<Access, Error> {
    let name = provider.key_variable();
    match key.filter(|key| !key.is_empty()) {
        _ if subscription => Ok(Access::Subscription),
        // The proxy would hold it and put it in, and Moat never handles these.
        Some(key) if agent::is_subscription_token(&key) => Err(Error::Invalid(format!(
            "{name} holds the token of a subscription, not an API key, and Moat does not take those. Sign in to your \
             subscription inside the VM with --subscription"
        ))),
        Some(key) => Ok(Access::ApiKey(key)),
        None => Err(Error::Invalid(format!(
            "{name} is not set. Moat needs no sudo, which would not pass it on.\n\
             Or sign in to your subscription inside the VM with --subscription"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// The command for the review names the whole commit, for which no tag can be taken, and compares the files instead of
    /// going through the commits. What Git shows then is tested in the red-team suite.
    #[test]
    fn the_command_for_the_review_hides_nothing() {
        let result = |commits, unchanged| Imported {
            base: "0e5cbc8a".repeat(5),
            branch: "moat/4be1c0".to_owned(),
            unchanged,
            commit: "00".repeat(20),
            commits,
        };
        let review = format!(
            "Review them before you use them: git diff {} moat/4be1c0",
            "0e5cbc8a".repeat(5)
        );
        assert_eq!(
            describe(&result(1, false)),
            format!("1 commit on the branch moat/4be1c0. {review}")
        );
        assert_eq!(
            describe(&result(2, true)),
            format!("2 commits on the branch moat/4be1c0, as before. {review}")
        );
    }

    #[test]
    fn a_subscription_has_to_be_asked_for() {
        let key = || Some("sk-x".to_owned());
        for provider in [Provider::Anthropic, Provider::OpenAi] {
            let access = |subscription, key| access(provider, subscription, key);
            assert_eq!(access(false, key()).ok(), Some(Access::ApiKey("sk-x".to_owned())));
            assert_eq!(access(true, key()).ok(), Some(Access::Subscription));
            assert_eq!(access(true, None).ok(), Some(Access::Subscription));
            for missing in [None, Some(String::new())] {
                let err = access(false, missing).expect_err("no key").to_string();
                for part in [provider.key_variable(), "no sudo", "--subscription"] {
                    assert!(err.contains(part), "{err}");
                }
            }
        }
    }

    #[test]
    fn files_that_come_back_are_named_by_the_user_and_the_project() {
        let args = |out: &[&str]| RunArgs {
            out: out.iter().map(|&path| path.to_owned()).collect(),
            ..RunArgs::default()
        };
        let file = Some("[output]\npaths = [\"dist\", \"coverage/\"]");
        for (out, file, want) in [
            (&[][..], None, None),
            (&[], Some(""), None),
            (&["a"], None, Some(vec!["a"])),
            (&["coverage", "a"], file, Some(vec!["coverage", "a", "dist"])),
        ] {
            let wanted = wanted(&args(out), file).expect("paths");
            let paths = wanted.map(|wanted| wanted.paths().to_vec());
            assert_eq!(paths, want.map(|want| want.into_iter().map(str::to_owned).collect()));
        }
        let limited = RunArgs {
            out_max: Some(1),
            ..RunArgs::default()
        };
        assert!(wanted(&limited, None).is_err());
        assert!(wanted(&limited, file).is_ok());
        assert!(wanted(&args(&[]), Some("[output]\npaths = [\"../x\"]")).is_err());
    }

    #[test]
    fn the_token_of_a_subscription_is_refused() {
        for token in ["sk-ant-oat01-secret", " sk-ant-oat01-secret"] {
            let err = access(Provider::Anthropic, false, Some(token.to_owned()));
            let err = err.expect_err("a token").to_string();
            assert!(err.contains("--subscription") && !err.contains("secret"), "{err}");
        }
    }

    #[test]
    fn who_says_which_version_of_the_agent() {
        let file = "[agents]\nclaude = \"2.1.352\"";
        let user = || Some("latest".to_owned());
        for (program, asked, file, want) in [
            (Program::Claude, None, None, None),
            (
                Program::Claude,
                None,
                Some(file),
                Some(Version::Project("2.1.352".to_owned())),
            ),
            (
                Program::Claude,
                user(),
                Some(file),
                Some(Version::User("latest".to_owned())),
            ),
            (Program::Codex, None, Some(file), None),
            (Program::Codex, user(), None, Some(Version::User("latest".to_owned()))),
            (Program::Shell, None, Some(file), None),
        ] {
            assert_eq!(
                agent_version(program, asked, file).expect("versions"),
                want,
                "{program:?}"
            );
        }
        let err = agent_version(Program::Codex, None, Some("[agents]\nclaude = \"npm:evil\""));
        let err = err.expect_err("not a version").to_string();
        assert!(err.starts_with("moat.toml: agents: \"npm:evil\""), "{err}");
    }

    #[test]
    fn the_users_script_is_a_file_that_is_not_too_large() {
        let dir = std::env::temp_dir().join(format!("moat-setup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("my setup.sh");
        let largest = vec![b'x'; 1 << 20];
        std::fs::write(&file, &largest).expect("write");
        let want = Origin::Host {
            name: "my setup.sh".to_owned(),
            content: largest,
        };
        assert_eq!(read_script(&file).ok(), Some(want));
        std::fs::write(&file, vec![b'x'; (1 << 20) + 1]).expect("write");
        for (path, why) in [
            (&file, "larger than 1 MiB"),
            (&dir, "not an ordinary file"),
            (&PathBuf::from("/dev/zero"), "not an ordinary file"),
            (&dir.join("nothing"), "No such file"),
        ] {
            let err = read_script(path).expect_err(why).to_string();
            assert!(err.contains(why), "{err}");
        }
        std::fs::remove_dir_all(&dir).expect("remove");
    }

    #[test]
    fn unknown_presets_and_hosts_are_named() {
        assert_eq!(presets(&["npm".to_owned()]).ok(), Some(vec![Preset::Npm]));
        let err = presets(&["rubygems".to_owned()]).expect_err("unknown").to_string();
        assert!(err.contains("'rubygems'") && err.contains("github-read"), "{err}");
        assert_eq!(allowed(&["*.example.com".to_owned()]).expect("a host").len(), 1);
        let err = allowed(&["*".to_owned()]).expect_err("everything").to_string();
        assert!(err.contains("--allow *"), "{err}");
    }
}
