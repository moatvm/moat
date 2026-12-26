//! `moat run`: reads the policy and the credentials, and starts a session with them.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use moatvm_policy::{Mode, Preset};
use moatvm_rootfs::Reference;
use moatvm_session::agent::{self, Access, Agent};
use moatvm_session::{Error, Machine, Repository, Session, Spec, User};

use crate::cli::{EXIT_MOAT, EXIT_OK};

/// The arguments of `moat run claude`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunArgs {
    /// Names of presets, on top of those in `moat.toml`.
    pub presets: Vec<String>,
    pub image: Option<String>,
    pub subscription: bool,
    /// For the agent.
    pub args: Vec<String>,
}

/// Runs a session and returns the exit code of the agent.
pub fn run(args: RunArgs) -> u8 {
    match session(args) {
        Ok(code) => code,
        Err(err) => {
            say(&err.to_string());
            EXIT_MOAT
        }
    }
}

/// Everything Moat itself says goes to standard error: standard output belongs to the agent.
fn say(text: &str) {
    for line in text.lines() {
        // Not eprintln!, which panics when the terminal is gone. The result still has to be fetched then.
        let _ = writeln!(std::io::stderr(), "moat: {line}");
    }
}

fn session(args: RunArgs) -> Result<u8, Error> {
    if !cfg!(target_os = "linux") {
        return Err(Error::Invalid("microVMs run only on Linux so far".to_owned()));
    }
    let machine = machine()?;
    let dir = std::env::current_dir().map_err(|e| Error::Invalid(format!("the current directory: {e}")))?;
    let repository = Repository::open(&dir, User::current()?)?;

    let file = repository.policy_file()?;
    let presets = presets(&args.presets)?;
    let subscription = args.subscription
        || presets.contains(&Preset::AnthropicSubscription)
        || agent::wants_subscription(file.as_deref());
    let access = access(subscription, std::env::var("ANTHROPIC_API_KEY").ok())?;
    let interactive = moatvm_session::interactive();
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
    let watched = std::io::stderr().is_terminal();
    let mut session = Session::start(&machine, spec, &|step| {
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
            let commits = if result.commits == 1 { "commit" } else { "commits" };
            say(&format!(
                "{} {commits} on the branch {}. Review them before you use them: git log -p HEAD..{}",
                result.commits, result.branch, result.branch
            ));
        }
        None => say("the agent has not changed anything"),
    }
    for what in &outcome.left_behind {
        say(what);
    }
    let exit = ended?;
    Ok(if exit.code == 0 { EXIT_OK } else { exit.code })
}

/// Where the parts and the state are. `make dist` lays out the first.
fn machine() -> Result<Machine, Error> {
    let from_env = |name| std::env::var_os(name).filter(|dir| !dir.is_empty()).map(PathBuf::from);
    let parts = match from_env("MOAT_LIB_DIR") {
        Some(dir) => dir,
        None => {
            let program = std::env::current_exe().map_err(|e| Error::Invalid(format!("find this program: {e}")))?;
            let prefix = program.parent().and_then(|dir| dir.parent());
            prefix.map(|dir| dir.join("lib/moat")).unwrap_or_default()
        }
    };
    if !parts.is_dir() {
        return Err(Error::Invalid(format!(
            "{} does not exist: it should have firecracker, jailer, vmlinux, mke2fs, moat-init and the image \
             (make dist, or set MOAT_LIB_DIR)",
            parts.display()
        )));
    }
    let state = from_env("MOAT_STATE_DIR").unwrap_or_else(|| PathBuf::from("/var/lib/moat"));
    // Programs that run in another directory get these paths as well.
    let absolute = |dir: PathBuf| {
        std::path::absolute(&dir).map_err(|e| Error::Invalid(format!("the directory {}: {e}", dir.display())))
    };
    Ok(Machine {
        state: absolute(state)?,
        parts: absolute(parts)?,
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
        None => Err(Error::Invalid(
            "ANTHROPIC_API_KEY is not set. With sudo it has to be passed on: \
             sudo --preserve-env=ANTHROPIC_API_KEY moat run claude\n\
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
            assert!(
                err.contains("--preserve-env") && err.contains("--subscription"),
                "{err}"
            );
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
