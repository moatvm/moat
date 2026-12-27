//! `moat run`: reads the policy and the credentials, and starts a session with them.

use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use moatvm_policy::{HostName, HostPattern, Mode, Policy, Preset, Setup};
use moatvm_rootfs::Reference;
use moatvm_session::agent::{self, Access, Agent, Provider};
use moatvm_session::setup::{Origin, Script};
use moatvm_session::{Error, Imported, Machine, Repository, Server, Session, Spec, User, Viewed, client, hide_memory};
use serde::{Deserialize, Serialize};

use crate::cli::{EXIT_MOAT, EXIT_OK};
use crate::sessions::key;
use crate::trust;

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

    /// Its image in the directory with Moat's parts.
    fn image(self) -> &'static str {
        match self {
            Self::Claude => "images/claude",
            Self::Codex => "images/codex",
            Self::Shell | Self::Command => "images/base",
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

/// Runs a session and returns the exit code of the program.
pub fn run(args: RunArgs) -> Result<u8, Error> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(Error::Invalid("microVMs run only on Linux and macOS".to_owned()));
    }
    // Behind sudo this also gives up root, which nothing here needs.
    let user = User::current()?;
    hide_credentials()?;
    let values = Values::from_env(&args)?;
    // Before there is a session, so that nothing of the file counts before the user has seen it.
    let policy = trust::policy_file(&repository(user.clone())?, &state(&user)?, args.trust_policy)?;
    if moatvm_session::interactive() {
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
        return client::start(command, key, Request { args, values, policy }).map(Viewed::code);
    }
    let server = Arc::new(Server::foreground());
    let code = finish(&server, session(args, values, policy, &server));
    Ok(code)
}

/// Keeps the credentials from other programs of the user. This comes before this process has them, or as soon as it can.
fn hide_credentials() -> Result<(), Error> {
    hide_memory().map_err(|e| Error::Invalid(format!("protect the credentials: {e}")))
}

/// The process a session runs in. Its standard input is the connection to `moat run`.
pub fn session_process() -> Result<u8, Error> {
    hide_credentials()?;
    let (server, Request { args, values, policy }) = Server::background()?;
    let server = Arc::new(server);
    Ok(finish(&server, session(args, values, policy, &server)))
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
        server.say(&err.to_string());
        EXIT_MOAT
    });
    server.end(code);
    code
}

/// The repository that this directory is in.
fn repository(user: User) -> Result<Repository, Error> {
    let dir = std::env::current_dir().map_err(|e| Error::Invalid(format!("the current directory: {e}")))?;
    Repository::open(&dir, user)
}

/// `file` is the text of `moat.toml`. It is not read again.
fn session(args: RunArgs, values: Values, file: Option<String>, server: &Arc<Server>) -> Result<u8, Error> {
    let say = |text: &str| server.say(text);
    let user = User::current()?;
    let machine = machine(&user)?;
    let repository = repository(user)?;

    let presets = presets(&args.presets)?;
    let hosts = allowed(&args.allowed)?;
    let access = match args.program.provider() {
        Some(provider) => {
            let subscription = args.subscription || provider.wants_subscription(file.as_deref(), &presets);
            Some((provider, access(provider, subscription, values.api_key)?))
        }
        None => None,
    };
    let interactive = server.has_terminal();
    // Without a terminal there is nobody to ask.
    let mode = if interactive { Mode::Ask } else { Mode::Deny };
    let model = access.as_ref().map(|(provider, access)| (*provider, access));
    let policy = agent::policy(file.as_deref(), &presets, &hosts, mode, model)?;
    let image = match &args.image {
        Some(image) => image.parse()?,
        None => own_image(&machine.parts, args.program)?,
    };
    let mut agent = match (args.program, model) {
        (Program::Claude, Some((_, access))) => Agent::claude(args.args, access)?,
        (Program::Codex, Some((_, access))) => Agent::codex(args.args, access)?,
        (Program::Shell, _) => Agent::shell(args.args),
        _ => Agent::command(args.args),
    };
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

    if repository.dirty {
        say("there are uncommitted changes, and the agent does not get them: it starts from the last commit");
    }
    for provider in Provider::with_a_subscription(&policy) {
        say(&format!(
            "with a subscription the agent can also send data to another account at {provider} (docs/threat-model.md)"
        ));
    }
    let spec = Spec {
        image,
        agent,
        policy,
        repository,
        scripts,
    };
    // Between the steps there is only something to see for a person.
    let watched = interactive || io::stderr().is_terminal();
    let mut session = Session::start(&machine, spec, server, &|step| {
        if watched {
            say(step);
        }
    })?;
    say(&format!(
        "session {}, log in {}",
        session.branch(),
        session.log().display()
    ));
    // If this fails there is no agent, and so no work of it. The VM ends with the session.
    session.set_up()?;
    let ended = session.run();
    // Also when the connection to the agent broke: what it has done so far may still be there.
    let outcome = session.finish()?;
    match outcome.result {
        Some(result) => {
            say(&describe(&result));
        }
        None => say("the agent has not changed anything"),
    }
    for what in &outcome.left_behind {
        say(what);
    }
    let exit = ended?;
    Ok(if exit.code == 0 { EXIT_OK } else { exit.code })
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

/// The commits of a session in words.
pub fn describe(result: &Imported) -> String {
    let Imported {
        branch,
        commits,
        unchanged,
        ..
    } = result;
    let what = if *commits == 1 { "commit" } else { "commits" };
    let nothing_new = if *unchanged { ", as before" } else { "" };
    format!(
        "{commits} {what} on the branch {branch}{nothing_new}. Review them before you use them: git log -p HEAD..{branch}"
    )
}

/// A directory from the environment. Programs that run in another directory get it as well.
fn from_env(name: &str) -> Result<Option<PathBuf>, Error> {
    let dir = std::env::var_os(name).filter(|dir| !dir.is_empty()).map(PathBuf::from);
    dir.map(|dir| std::path::absolute(&dir))
        .transpose()
        .map_err(|e| Error::Invalid(format!("{name}: {e}")))
}

/// Where the state of all sessions of the user is.
pub fn state(user: &User) -> Result<PathBuf, Error> {
    if let Some(dir) = from_env("MOAT_STATE_DIR")? {
        return Ok(dir);
    }
    if cfg!(target_os = "macos") {
        return Ok(user.home().join("Library/Application Support/moat"));
    }
    // The specification says to ignore a relative one.
    let dir = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .unwrap_or_else(|| user.home().join(".local/state"));
    Ok(dir.join("moat"))
}

/// Where the parts and the state are. `make dist` lays out the first.
fn machine(user: &User) -> Result<Machine, Error> {
    let program = std::env::current_exe().map_err(|e| Error::Invalid(format!("find this program: {e}")))?;
    let parts = match from_env("MOAT_LIB_DIR")? {
        Some(dir) => dir,
        None => {
            let prefix = program.parent().and_then(|dir| dir.parent());
            prefix.map_or_default(|dir| dir.join("lib/moat"))
        }
    };
    if !parts.is_dir() {
        let kernel = if cfg!(target_os = "macos") { "vmlinux, " } else { "" };
        return Err(Error::Invalid(format!(
            "{} does not exist: it should have {kernel}mke2fs, moat-init and the images \
             (make dist, or set MOAT_LIB_DIR)",
            parts.display()
        )));
    }
    Ok(Machine {
        state: state(user)?,
        parts,
        #[cfg(not(target_os = "macos"))]
        service: moatvm_vmd::SOCKET.into(),
        #[cfg(target_os = "macos")]
        program,
    })
}

/// The image that belongs to the program. A release comes without them.
fn own_image(parts: &Path, program: Program) -> Result<Reference, Error> {
    let image = parts.join(program.image());
    if !image.is_dir() {
        return Err(Error::Invalid(format!(
            "{} does not exist. A release has no images: deploy/build-images.sh in its directory builds them, and on Linux \
             `sudo deploy/install.sh install . /usr/local` installs them. In the repository `make dist` does",
            image.display()
        )));
    }
    Ok(Reference::Layout(image))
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
    use super::*;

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
    fn the_token_of_a_subscription_is_refused() {
        for token in ["sk-ant-oat01-secret", " sk-ant-oat01-secret"] {
            let err = access(Provider::Anthropic, false, Some(token.to_owned()));
            let err = err.expect_err("a token").to_string();
            assert!(err.contains("--subscription") && !err.contains("secret"), "{err}");
        }
    }

    #[test]
    fn missing_images_have_to_be_built() {
        let err = own_image(Path::new("/nonexistent"), Program::Codex)
            .expect_err("no image")
            .to_string();
        assert!(
            err.contains("/nonexistent/images/codex") && err.contains("deploy/build-images.sh"),
            "{err}"
        );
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
