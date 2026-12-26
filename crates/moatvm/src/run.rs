//! `moat run`: reads the policy and the credentials, and starts a session with them.

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use moatvm_policy::{Mode, Preset};
use moatvm_rootfs::Reference;
use moatvm_session::agent::{self, Access, Agent};
use moatvm_session::{Error, Imported, Machine, Repository, Server, Session, Spec, User, Viewed, client};
use serde::{Deserialize, Serialize};

use crate::cli::{EXIT_MOAT, EXIT_OK};
use crate::sessions::key;

/// The arguments of `moat run claude`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunArgs {
    /// Names of presets, on top of those in `moat.toml`.
    pub presets: Vec<String>,
    pub image: Option<String>,
    pub subscription: bool,
    /// For the agent.
    pub args: Vec<String>,
}

/// The name of the command with which `moat` starts itself again, as the process a session runs in.
pub const SESSION_PROCESS: &str = "session-process";

/// The variable with the key for the Anthropic API.
const API_KEY: &str = "ANTHROPIC_API_KEY";

/// What the session process gets from `moat run`.
#[derive(Serialize, Deserialize)]
struct Request {
    args: RunArgs,
    /// Not in the environment and not among the arguments, where other programs could see it.
    api_key: Option<String>,
}

/// Runs a session and returns the exit code of the agent.
pub fn run(args: RunArgs) -> Result<u8, Error> {
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(Error::Invalid("microVMs run only on Linux and macOS".to_owned()));
    }
    let api_key = std::env::var(API_KEY).ok();
    if moatvm_session::interactive() {
        // The session gets a process of its own, so that it can go on without this terminal.
        let key = key()?;
        let program = std::env::current_exe().map_err(|e| Error::Invalid(format!("find this program: {e}")))?;
        let mut command = Command::new(program);
        command.arg(SESSION_PROCESS).env_remove(API_KEY);
        return client::start(command, key, Request { args, api_key }).map(Viewed::code);
    }
    let server = Arc::new(Server::foreground());
    let code = finish(&server, session(args, api_key, &server));
    Ok(code)
}

/// The process a session runs in. Its standard input is the connection to `moat run`.
pub fn session_process() -> Result<u8, Error> {
    let (server, Request { args, api_key }) = Server::background()?;
    let server = Arc::new(server);
    Ok(finish(&server, session(args, api_key, &server)))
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

fn session(args: RunArgs, api_key: Option<String>, server: &Arc<Server>) -> Result<u8, Error> {
    let say = |text: &str| server.say(text);
    if cfg!(target_os = "macos") && moatvm_session::is_root() {
        return Err(Error::Invalid(
            "on macOS moat needs no root and must not have it: run it without sudo".to_owned(),
        ));
    }
    let machine = machine()?;
    let dir = std::env::current_dir().map_err(|e| Error::Invalid(format!("the current directory: {e}")))?;
    let repository = Repository::open(&dir, User::current()?)?;

    let file = repository.policy_file()?;
    let presets = presets(&args.presets)?;
    let subscription = args.subscription
        || presets.contains(&Preset::AnthropicSubscription)
        || agent::wants_subscription(file.as_deref());
    let access = access(subscription, api_key)?;
    let interactive = server.has_terminal();
    // As the concept has it. Nobody is asked yet, so for now both deny.
    let mode = if interactive { Mode::Ask } else { Mode::Deny };
    let policy = agent::policy(file.as_deref(), &presets, mode, &access)?;
    let image = match args.image {
        Some(image) => image,
        None => {
            let dir = machine.parts.join("images/claude");
            format!("oci:{}", dir.display())
        }
    };
    let image: Reference = image.parse()?;
    let agent = Agent::claude(args.args, &access)?;

    if repository.dirty {
        say("there are uncommitted changes, and the agent does not get them: it starts from the last commit");
    }
    if access == Access::Subscription {
        say("with a subscription the agent can also send data to another account at Anthropic (docs/threat-model.md)");
    }
    let spec = Spec {
        image,
        agent,
        policy,
        repository,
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

/// Where the state of all sessions is.
pub fn state() -> Result<PathBuf, Error> {
    match from_env("MOAT_STATE_DIR")? {
        Some(dir) => Ok(dir),
        // Nothing there runs as root, so everything is the user's.
        None if cfg!(target_os = "macos") => Ok(User::current()?.home().join("Library/Application Support/moat")),
        None => Ok(PathBuf::from("/var/lib/moat")),
    }
}

/// Where the parts and the state are. `make dist` lays out the first.
fn machine() -> Result<Machine, Error> {
    let program = std::env::current_exe().map_err(|e| Error::Invalid(format!("find this program: {e}")))?;
    let parts = match from_env("MOAT_LIB_DIR")? {
        Some(dir) => dir,
        None => {
            let prefix = program.parent().and_then(|dir| dir.parent());
            prefix.map(|dir| dir.join("lib/moat")).unwrap_or_default()
        }
    };
    if !parts.is_dir() {
        let firecracker = if cfg!(target_os = "macos") {
            ""
        } else {
            "firecracker, jailer, "
        };
        return Err(Error::Invalid(format!(
            "{} does not exist: it should have {firecracker}vmlinux, mke2fs, moat-init and the image \
             (make dist, or set MOAT_LIB_DIR)",
            parts.display()
        )));
    }
    Ok(Machine {
        state: state()?,
        parts,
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

/// How the tokens of a subscription begin, for example those of `claude setup-token`.
const SUBSCRIPTION_TOKEN: &str = "sk-ant-oat";

fn access(subscription: bool, key: Option<String>) -> Result<Access, Error> {
    match key.filter(|key| !key.is_empty()) {
        _ if subscription => Ok(Access::Subscription),
        // The proxy would hold it and put it in, and Moat never handles these.
        Some(key) if key.trim_start().starts_with(SUBSCRIPTION_TOKEN) => Err(Error::Invalid(
            "ANTHROPIC_API_KEY holds the token of a Claude subscription, not an API key, and Moat does not take \
             those. Sign in to your subscription inside the VM with --subscription"
                .to_owned(),
        )),
        Some(key) => Ok(Access::ApiKey(key)),
        None if cfg!(target_os = "macos") => Err(Error::Invalid(
            "ANTHROPIC_API_KEY is not set.\n\
             Or sign in to your Claude subscription inside the VM with --subscription"
                .to_owned(),
        )),
        None => Err(Error::Invalid(
            "ANTHROPIC_API_KEY is not set. With sudo it has to be passed on: \
             sudo -E moat run claude\n\
             (or with sudo-rs, as on Ubuntu since 25.10: sudo --preserve-env=ANTHROPIC_API_KEY moat run claude)\n\
             Or sign in to your Claude subscription inside the VM with --subscription"
                .to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subscription_has_to_be_asked_for() {
        let key = || Some("sk-ant-x".to_owned());
        assert_eq!(access(false, key()).ok(), Some(Access::ApiKey("sk-ant-x".to_owned())));
        assert_eq!(access(true, key()).ok(), Some(Access::Subscription));
        assert_eq!(access(true, None).ok(), Some(Access::Subscription));
        for missing in [None, Some(String::new())] {
            let err = access(false, missing).expect_err("no key").to_string();
            assert!(err.contains("--subscription"), "{err}");
            // Nobody should get used to that where it is not needed.
            assert_eq!(err.contains("sudo -E"), !cfg!(target_os = "macos"), "{err}");
        }
    }

    #[test]
    fn the_token_of_a_subscription_is_refused() {
        for token in ["sk-ant-oat01-secret", " sk-ant-oat01-secret"] {
            let err = access(false, Some(token.to_owned())).expect_err("a token").to_string();
            assert!(err.contains("--subscription") && !err.contains("secret"), "{err}");
        }
    }

    #[test]
    fn unknown_presets_are_named() {
        assert_eq!(presets(&["npm".to_owned()]).ok(), Some(vec![Preset::Npm]));
        let err = presets(&["pypi".to_owned()]).expect_err("unknown").to_string();
        assert!(err.contains("'pypi'") && err.contains("github-read"), "{err}");
    }
}
