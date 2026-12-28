//! Command line handling for `moat`.
//!
//! The commands planned for the first release are in `docs/concept.md`; so far there are `moat run` and what goes with
//! it.

use std::ffi::OsString;
use std::io::Write;

use moatvm_policy::{HostName, is_agent_version, is_user, output_path};
use moatvm_session::NETWORK_PROCESS;

use crate::images;
use crate::log::{self, LogArgs};
use crate::outputs::{self, GetArgs};
use crate::run::{self, Program, RunArgs, SESSION_PROCESS, SecretArg};
use crate::sessions::{self, say};
use crate::{sign_ins, web};

/// The command succeeded.
pub const EXIT_OK: u8 = 0;
/// Writing the output failed, for example because the reader closed the pipe.
const EXIT_IO: u8 = 1;
/// The arguments were not understood.
const EXIT_USAGE: u8 = 2;
/// Moat itself failed, as opposed to the agent, whose exit code is passed on. The same as in container tools.
pub const EXIT_MOAT: u8 = 125;

const USAGE: &str = "\
Run coding agents in a microVM with egress and ingress you control.

Usage: moat [OPTIONS] <COMMAND>

Commands:
  run               Run an agent, a shell or a program on a clone of the current repository
  ls                List the running sessions
  attach [SESSION]  Show a running agent on this terminal
  exec [SESSION]    Run a program in the VM of a session, or a shell
  pull [SESSION]    Fetch the commits an agent has made so far
  get <SESSION> <PATH>...
                    Fetch files of the workspace that are not in Git
  stop [SESSION]    End an agent and fetch its work
  log [SESSION]     Show what a session did on the network
  log prune         Remove the logs of old sessions
  outputs [prune]   List the files that sessions have brought besides commits, or remove old ones
  images [prune]    List the converted images, or remove those that no session uses
  sign-ins [forget] List the repositories for which a sign-in is kept, or forget them all
  web               Show the sessions in a browser. Optional: needs moat-web, which comes by itself

Options:
  -h, --help        Print this help
  -V, --version     Print the version

Moat is in early development. See https://github.com/moatvm/moat for the plan.
";

const USAGE_RUN: &str = "\
Run an agent or another program in a microVM, on a clone of the current repository. Its commits come back as a branch.

Usage: moat run [OPTIONS] <claude|codex|shell> [-- <ARGS>...]
       moat run [OPTIONS] -- <COMMAND>...

Arguments:
  <ARGS>...             Passed on to the agent, for example: -- -p \"Fix the failing tests\"
  <COMMAND>...          A program in the image and its arguments, for example: -- npm test

Options:
  -d, --detach            Return as soon as the agent runs, and print the session's six digits. moat attach shows it, moat
                          ls says if it has a question. An agent that asks something waits until somebody attaches.
                          What it prints is lost when it ends, and only commits come back. In CI, leave this out
      --policy <PRESETS>  Allow more than moat.toml does: a list of presets such as npm,github-read
      --allow <HOST>      Allow everything at a host, or below one with *.example.com. Can be repeated
      --secret <NAME=HOST[:HEADER]>
                          Give the program a placeholder for the variable NAME. The proxy puts in the value, only for
                          HOST, and only in HEADER or where APIs expect a key. Allows nothing. Can be repeated
      --trust-policy      Use moat.toml without asking, for scripts and CI. Whoever can change the file decides then
                          what the agent may reach
      --subscription      Sign in to Claude or ChatGPT inside the VM instead of using an API key. At a terminal Moat
                          asks whether to keep the sign-in for the next sessions of this repository
      --image <IMAGE>     Use another image than Moat's own: a name in a registry, or a directory such as ./my-image
      --agent-version <VERSION>
                          Install this version of claude or codex, such as 1.2.3 or latest, if the image has none.
                          Wins over [agents] in moat.toml
      --name <NAME>       Call the session this, on top of its six digits: lowercase letters, digits and -. Every command
                          for a session takes it. The agent sees it, because the branch is moat/<NAME>-<SESSION>
      --setup <FILE>      Run a script of yours in the VM before the agent starts, after the one in moat.toml
      --setup-user <USER>
                          Who runs it there, such as root. Default: the user of the image
      --out <PATH>        Bring back a file or a directory of the workspace that is not in Git, such as dist/, also if the
                          program fails. If it is missing after a success, moat exits with 125. Can be repeated
      --out-dir <DIR>     Where that goes: an empty directory, or one that does not exist yet. Default: a new one that
                          moat outputs shows
      --out-max <SIZE>    How much that may be, such as 5 GB. Default 1 GiB
      --rev <COMMIT>      Start from this commit or branch instead of HEAD. moat.toml is still that of your checkout
  -h, --help              Print this help

A clean build of a branch that you have reviewed, without an agent:
  moat run --rev moat/<SESSION> --out dist/ -- make dist
Files that come back were made in the VM. Check them before you run or open them.

If the image does not have claude or codex, as Moat's own, Moat installs it in the VM with npm, in every session, and the
session may read packages from npm then: https://github.com/moatvm/moat/blob/main/docs/agents.md#images

Environment:
  ANTHROPIC_API_KEY  The key for claude. The VM gets a placeholder; the proxy puts in the key.
  OPENAI_API_KEY     The same for codex
  MOAT_STATE_DIR     Images and session logs, default ~/.local/state/moat, and on macOS
                     ~/Library/Application Support/moat
  MOAT_LIB_DIR       What makes the disk of a VM and runs in it, default ../lib/moat next to the program
  MOAT_KEY           The key that opens Moat's menu, such as ctrl-], or none; default ctrl-q

A moat.toml in the repository can open more than you want. Moat shows what it opens and asks before it uses a new or
changed one.

On a terminal the session goes on if you leave it (Ctrl-Q, then d) or close the window: moat attach shows it again.
With --detach it starts like that. This needs no terminal, but without one Moat cannot ask about moat.toml.

On Linux the VM comes from the service moat-vmd, for members of the group moat. Moat itself needs no root.
";

const USAGE_LS: &str = "\
List the running sessions.

Usage: moat ls [OPTIONS]

Options:
      --all   Also those that have ended and still have a log, and when each has started
  -h, --help  Print this help
";

const USAGE_ATTACH: &str = "\
Show a running agent on this terminal. If it is shown on another one, it leaves that.

Usage: moat attach [SESSION]

Arguments:
  [SESSION]  A session from moat ls: its digits, its name or the start of one. Not needed if only one is running

Ctrl-Q opens Moat's menu: d leaves the agent and lets it go on, s stops it. MOAT_KEY sets another key.
";

const USAGE_EXEC: &str = "\
Run a program in the VM of a session, next to the agent and with the same user, directory and network.

Usage: moat exec [SESSION] [-- <COMMAND>...]

Arguments:
  [SESSION]     A session from moat ls: its digits, its name or the start of one. Not needed if only one is running
  <COMMAND>...  The program and its arguments; default a shell
";

const USAGE_PULL: &str = "\
Fetch the commits an agent has made so far, as the branch moat/<SESSION> or moat/<NAME>-<SESSION>. The agent goes on.

Usage: moat pull [SESSION]

Arguments:
  [SESSION]  A session from moat ls: its digits, its name or the start of one. Not needed if only one is running
";

const USAGE_GET: &str = "\
Fetch files of the workspace that are not in Git, such as a report, while the agent goes on. They go to a new directory,
which moat outputs shows.

Usage: moat get [OPTIONS] <SESSION> <PATH>...

Arguments:
  <SESSION>  A session from moat ls: its digits, its name or the start of one
  <PATH>...  Files or directories, relative to the workspace

Options:
      --out-dir <DIR>   Another place: an empty directory, or one that does not exist yet
      --out-max <SIZE>  How much it may be, such as 5 GB. Default 1 GiB
  -h, --help            Print this help

The files were made in the VM. Check them before you run or open them.
";

const USAGE_OUTPUTS: &str = "\
List the files that sessions have brought besides commits: with --out, [output] in moat.toml or moat get.

Usage: moat outputs
       moat outputs prune [--older-than <DAYS>]

moat outputs prune removes old ones: see moat outputs prune --help.
";

const USAGE_PRUNE_OUTPUTS: &str = "\
Remove the files that old sessions have brought besides commits. Those of sessions that are running stay, and so does
what went to a directory of --out-dir.

Usage: moat outputs prune [OPTIONS]

Options:
      --older-than <DAYS>  Only those that are older than this, default 30. With 0 it is all of them
  -h, --help               Print this help
";

const USAGE_STOP: &str = "\
End an agent, fetch its work and end its VM.

Usage: moat stop [SESSION]

Arguments:
  [SESSION]  A session from moat ls: its digits, its name or the start of one. Not needed if only one is running
";

const USAGE_LOG: &str = "\
Show what a session did on the network: every connection, every DNS lookup and every denial. Times are in UTC.

Usage: moat log [OPTIONS] [SESSION]
       moat log prune [--older-than <DAYS>]

Arguments:
  [SESSION]  A session from moat ls --all: its digits, its name or the start of one. Not needed if only one is running

Options:
      --denied  Only what was stopped
      --follow  Go on until the session ends
      --json    The lines as they are in the file, one JSON object each
  -h, --help    Print this help

moat log prune removes the logs of sessions that have ended: see moat log prune --help.
";

const USAGE_PRUNE: &str = "\
Remove the logs of old sessions, and what Moat said in them. Those of sessions that are running stay.

Usage: moat log prune [OPTIONS]

Options:
      --older-than <DAYS>  Only sessions that ended longer ago than this, default 30. With 0 it is all that have ended
  -h, --help               Print this help
";

/// How old a log or an output is that `prune` removes, in days.
const OLD: u32 = 30;

const USAGE_IMAGES: &str = "\
List the images that Moat has converted, or remove those that no session uses.

Usage: moat images [prune]

Commands:
  prune  Remove them, and on Linux the copies that moat-vmd has made for VMs. The next session that needs an image makes
         it again, which takes some minutes

Images go by themselves when they were not used for 30 days, and the ones not used for the longest time when there are
more than 8.
";

const USAGE_SIGN_INS: &str = "\
List the repositories for which a sign-in to a subscription is kept, or forget them all.

Usage: moat sign-ins [forget]

Commands:
  forget  Remove all of them. Whoever has used them signs in again. A session that runs stays signed in until it ends

At a terminal, moat run --subscription asks whether to keep the sign-in. It is then on a small disk of its own, which goes
into the VMs of this repository and which Moat does not read. One that no session has used for 30 days goes by itself.

Forgetting does not sign you out at Anthropic or OpenAI. If something may have stolen a sign-in, end it there as well.
";

/// What the arguments ask for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help(&'static str),
    Version,
    Run(Box<RunArgs>),
    /// Not for users: see [`run::session_process`].
    SessionProcess,
    /// Not for users either: the network of a VM on macOS.
    NetworkProcess,
    List {
        all: bool,
    },
    Attach(Option<String>),
    Exec(Option<String>, Vec<String>),
    Pull(Option<String>),
    Get(GetArgs),
    Stop(Option<String>),
    Log(LogArgs),
    /// How many days old the logs are at least.
    PruneLogs(u32),
    Outputs,
    /// The same for outputs.
    PruneOutputs(u32),
    Images,
    PruneImages,
    SignIns,
    ForgetSignIns,
    /// The arguments are for `moat-web`.
    Web(Vec<OsString>),
}

/// Arguments that make no sense, and which help explains them.
#[derive(Debug, PartialEq, Eq)]
struct Misuse {
    what: String,
    help: &'static str,
}

/// Runs `moat` with `args` (without the program name) and returns the exit code.
///
/// Regular output goes to `out` and errors go to `err`, so tests can capture both. An agent uses the streams of the
/// process instead.
pub fn run<I>(args: I, out: &mut dyn Write, err: &mut dyn Write) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let result = match parse(args.into_iter()) {
        Ok(Command::Help(text)) => write!(out, "{text}").map(|()| EXIT_OK),
        Ok(Command::Version) => writeln!(out, "moat {}", env!("CARGO_PKG_VERSION")).map(|()| EXIT_OK),
        Ok(command) => {
            let result = match command {
                Command::Help(_) | Command::Version => Ok(EXIT_OK),
                Command::Run(args) => run::run(*args, out),
                Command::SessionProcess => run::session_process(),
                Command::NetworkProcess => run::network_process(),
                Command::List { all } => sessions::list(all, out),
                Command::Attach(session) => sessions::attach(session.as_deref()),
                Command::Exec(session, args) => sessions::exec(session.as_deref(), args),
                Command::Pull(session) => sessions::pull(session.as_deref()),
                Command::Get(args) => outputs::get(args),
                Command::Stop(session) => sessions::stop(session.as_deref()),
                Command::Log(args) => log::show(&args, out),
                Command::PruneLogs(days) => log::prune(days),
                Command::Outputs => outputs::list(out),
                Command::PruneOutputs(days) => outputs::prune(days),
                Command::Images => images::list(out),
                Command::PruneImages => images::prune(),
                Command::SignIns => sign_ins::list(out),
                Command::ForgetSignIns => sign_ins::forget(),
                Command::Web(args) => web::run(args),
            };
            return result.unwrap_or_else(|err| {
                say(&err.to_string());
                EXIT_MOAT
            });
        }
        Err(Misuse { what, help }) => {
            writeln!(err, "moat: {what}\n\nRun '{help} --help' for usage.").map(|()| EXIT_USAGE)
        }
    };
    result.unwrap_or(EXIT_IO)
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, Misuse> {
    let Some(first) = args.next() else {
        return Ok(Command::Help(USAGE));
    };
    match first.to_str() {
        Some("-h" | "--help") => Ok(Command::Help(USAGE)),
        Some("-V" | "--version") => Ok(Command::Version),
        Some("run") => parse_run(args),
        Some(SESSION_PROCESS) => Ok(Command::SessionProcess),
        Some(NETWORK_PROCESS) => Ok(Command::NetworkProcess),
        Some("ls") => parse_list(args),
        Some("log") => parse_log(args),
        Some("get") => parse_get(args),
        Some("outputs") => parse_outputs(args),
        Some("images") => {
            let more = ("prune", Command::PruneImages);
            parse_list_or(args, "moat images", USAGE_IMAGES, Command::Images, more)
        }
        Some("sign-ins") => {
            let more = ("forget", Command::ForgetSignIns);
            parse_list_or(args, "moat sign-ins", USAGE_SIGN_INS, Command::SignIns, more)
        }
        Some("web") => Ok(Command::Web(args.collect())),
        Some("attach") => Ok(match parse_session(args, "moat attach", false)? {
            Some((session, _)) => Command::Attach(session),
            None => Command::Help(USAGE_ATTACH),
        }),
        Some("exec") => Ok(match parse_session(args, "moat exec", true)? {
            Some((session, args)) => Command::Exec(session, args),
            None => Command::Help(USAGE_EXEC),
        }),
        Some("pull") => Ok(match parse_session(args, "moat pull", false)? {
            Some((session, _)) => Command::Pull(session),
            None => Command::Help(USAGE_PULL),
        }),
        Some("stop") => Ok(match parse_session(args, "moat stop", false)? {
            Some((session, _)) => Command::Stop(session),
            None => Command::Help(USAGE_STOP),
        }),
        _ => Err(Misuse {
            what: format!("unknown argument '{}'", first.display()),
            help: "moat",
        }),
    }
}

fn parse_list(args: impl Iterator<Item = OsString>) -> Result<Command, Misuse> {
    let mut all = false;
    for arg in args {
        match arg.to_str() {
            Some("-h" | "--help") => return Ok(Command::Help(USAGE_LS)),
            Some("--all") => all = true,
            _ => {
                return Err(Misuse {
                    what: format!("unknown argument '{}'", arg.display()),
                    help: "moat ls",
                });
            }
        }
    }
    Ok(Command::List { all })
}

fn parse_log(args: impl Iterator<Item = OsString>) -> Result<Command, Misuse> {
    let mut args = args.peekable();
    // No session has this name: see [`moatvm_session::Label`].
    if args.next_if(|arg| arg == "prune").is_some() {
        return parse_prune(args, "moat log prune", USAGE_PRUNE, Command::PruneLogs);
    }
    let mut log = LogArgs::default();
    let mut rest = Vec::new();
    for arg in args {
        match arg.to_str() {
            Some("--denied") => log.denied = true,
            Some("--follow") => log.follow = true,
            Some("--json") => log.json = true,
            _ => rest.push(arg),
        }
    }
    Ok(match parse_session(rest.into_iter(), "moat log", false)? {
        Some((session, _)) => Command::Log(LogArgs { session, ..log }),
        None => Command::Help(USAGE_LOG),
    })
}

fn parse_outputs(args: impl Iterator<Item = OsString>) -> Result<Command, Misuse> {
    let mut args = args.peekable();
    if args.next_if(|arg| arg == "prune").is_some() {
        return parse_prune(args, "moat outputs prune", USAGE_PRUNE_OUTPUTS, Command::PruneOutputs);
    }
    match args.next() {
        None => Ok(Command::Outputs),
        Some(arg) if arg == "-h" || arg == "--help" => Ok(Command::Help(USAGE_OUTPUTS)),
        Some(arg) => Err(Misuse {
            what: format!("unknown argument '{}'", arg.display()),
            help: "moat outputs",
        }),
    }
}

fn parse_get(mut args: impl Iterator<Item = OsString>) -> Result<Command, Misuse> {
    let misuse = |what: String| Misuse { what, help: "moat get" };
    let text = |arg: OsString| {
        arg.into_string()
            .map_err(|arg| misuse(format!("'{}' is not UTF-8", arg.display())))
    };
    let (mut get, mut words, mut only_words) = (GetArgs::default(), Vec::new(), false);
    while let Some(arg) = args.next() {
        let arg = text(arg)?;
        if only_words || !arg.starts_with('-') {
            words.push(arg);
            continue;
        }
        let (name, value) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (arg.as_str(), None),
        };
        match name {
            "-h" | "--help" => return Ok(Command::Help(USAGE_GET)),
            // Behind it a path can start with a dash.
            "--" => only_words = true,
            "--out-dir" | "--out-max" => {
                let value = match value {
                    Some(value) => value,
                    None => text(args.next().ok_or_else(|| misuse(format!("{name} needs a value")))?)?,
                };
                if name == "--out-dir" {
                    get.dir = Some(value);
                } else {
                    get.max_bytes = Some(out_max(&value).map_err(misuse)?);
                }
            }
            _ => return Err(misuse(format!("unknown option '{name}'"))),
        }
    }
    let mut words = words.into_iter();
    get.session = words.next().unwrap_or_default();
    get.paths = words
        .map(|path| out_path("moat get", &path).map_err(misuse))
        .collect::<Result<_, _>>()?;
    if get.session.is_empty() || get.paths.is_empty() {
        return Err(misuse("it takes a session and the paths to fetch from it".to_owned()));
    }
    Ok(Command::Get(get))
}

/// A path of the workspace. `what` is what it is for.
fn out_path(what: &str, path: &str) -> Result<String, String> {
    output_path(path).ok_or_else(|| {
        format!("{what} {path:?}: not the path of a file or a directory in the workspace, such as dist/")
    })
}

fn out_max(size: &str) -> Result<u64, String> {
    outputs::max_bytes(size).ok_or_else(|| format!("--out-max {size:?}: not a size such as 500 MB or 5 GB"))
}

fn parse_prune(
    mut args: impl Iterator<Item = OsString>,
    help: &'static str,
    usage: &'static str,
    prune: fn(u32) -> Command,
) -> Result<Command, Misuse> {
    let misuse = |what: String| Misuse { what, help };
    let mut days = OLD;
    while let Some(arg) = args.next() {
        let value = match arg.to_str() {
            Some("-h" | "--help") => return Ok(Command::Help(usage)),
            Some("--older-than") => args
                .next()
                .ok_or_else(|| misuse("--older-than needs a value".to_owned()))?,
            Some(arg) if arg.starts_with("--older-than=") => arg["--older-than=".len()..].into(),
            _ => return Err(misuse(format!("unknown argument '{}'", arg.display()))),
        };
        let number = value.to_str().and_then(|value| value.parse().ok());
        days = number.ok_or_else(|| {
            misuse(format!(
                "--older-than {}: not a number of days, such as 30",
                value.display()
            ))
        })?;
    }
    Ok(prune(days))
}

/// The arguments of a command that shows a list, or with one word does something with it.
fn parse_list_or(
    args: impl Iterator<Item = OsString>,
    help: &'static str,
    usage: &'static str,
    list: Command,
    (word, other): (&str, Command),
) -> Result<Command, Misuse> {
    let mut other = Some(other);
    let mut command = list;
    for arg in args {
        command = match arg.to_str() {
            Some("-h" | "--help") => return Ok(Command::Help(usage)),
            Some(arg) if arg == word && other.is_some() => other.take().unwrap_or(command),
            _ => {
                return Err(Misuse {
                    what: format!("unknown argument '{}'", arg.display()),
                    help,
                });
            }
        };
    }
    Ok(command)
}

/// The name of a session and a program for it.
type ForSession = (Option<String>, Vec<String>);

/// The arguments of a command for one session: its name, and with `program` a program after `--`. `None` if they ask for
/// help.
fn parse_session(
    mut args: impl Iterator<Item = OsString>,
    help: &'static str,
    program: bool,
) -> Result<Option<ForSession>, Misuse> {
    let misuse = |what: String| Misuse { what, help };
    let text = |arg: OsString| {
        arg.into_string()
            .map_err(|arg| misuse(format!("'{}' is not UTF-8", arg.display())))
    };
    let mut session = None;
    while let Some(arg) = args.next() {
        let arg = text(arg)?;
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--" if program => return Ok(Some((session, args.map(text).collect::<Result<_, _>>()?))),
            _ if arg.starts_with('-') => return Err(misuse(format!("unknown option '{arg}'"))),
            _ if session.is_none() => session = Some(arg),
            _ if program => return Err(misuse(format!("'{arg}': the program comes after --"))),
            _ => return Err(misuse(format!("'{arg}': only one session at a time"))),
        }
    }
    Ok(Some((session, Vec::new())))
}

fn parse_run(mut args: impl Iterator<Item = OsString>) -> Result<Command, Misuse> {
    let misuse = |what: String| Misuse { what, help: "moat run" };
    let text = |arg: OsString| {
        arg.into_string()
            .map_err(|arg| misuse(format!("'{}' is not UTF-8", arg.display())))
    };
    let (mut run, mut program) = (RunArgs::default(), None);
    while let Some(arg) = args.next() {
        let arg = text(arg)?;
        if arg == "--" {
            run.args = args.map(text).collect::<Result<_, _>>()?;
            break;
        }
        // --name value and --name=value.
        let (name, mut value) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_owned())),
            _ => (arg.as_str(), None),
        };
        let mut take = || match value.take() {
            Some(value) => Ok(value),
            None => match args.next() {
                Some(value) => text(value),
                None => Err(misuse(format!("{name} needs a value"))),
            },
        };
        match name {
            "-h" | "--help" => return Ok(Command::Help(USAGE_RUN)),
            "--policy" => run
                .presets
                .extend(take()?.split(',').map(|name| name.trim().to_owned())),
            "--allow" => run.allowed.push(take()?),
            "--secret" => run.secrets.push(secret(&take()?).map_err(misuse)?),
            "--image" => run.image = Some(take()?),
            "--setup" => run.setup = Some(take()?),
            "--name" => {
                let label = take()?;
                let label = label
                    .parse()
                    .map_err(|why| misuse(format!("--name {label:?}: {why}")))?;
                run.name = Some(label);
            }
            "--setup-user" => {
                let user = take()?;
                if !is_user(&user) {
                    return Err(misuse(format!(
                        "--setup-user '{user}': not a user such as root or 1000"
                    )));
                }
                run.setup_user = Some(user);
            }
            "--agent-version" => {
                let version = take()?;
                if !is_agent_version(&version) {
                    return Err(misuse(format!(
                        "--agent-version {version:?}: neither a whole version such as 1.2.3 nor a tag such as latest"
                    )));
                }
                run.agent_version = Some(version);
            }
            "--out" => run.out.push(out_path("--out", &take()?).map_err(misuse)?),
            "--out-dir" => run.out_dir = Some(take()?),
            "--out-max" => run.out_max = Some(out_max(&take()?).map_err(misuse)?),
            "--rev" => run.rev = Some(take()?),
            "-d" | "--detach" => run.detach = true,
            "--subscription" => run.subscription = true,
            "--trust-policy" => run.trust_policy = true,
            _ if name.starts_with('-') => return Err(misuse(format!("unknown option '{name}'"))),
            _ if program.is_none() => {
                program = Some(match name {
                    "claude" => Program::Claude,
                    "codex" => Program::Codex,
                    "shell" => Program::Shell,
                    _ => {
                        return Err(misuse(format!(
                            "unknown agent '{arg}': there are claude, codex and shell. Another program comes after --"
                        )));
                    }
                });
            }
            _ => return Err(misuse(format!("'{arg}': arguments for the agent come after --"))),
        }
        if value.is_some() {
            return Err(misuse(format!("{name} takes no value")));
        }
    }
    run.program = match program {
        Some(program) => program,
        None if run.args.first().is_some_and(|program| !program.is_empty()) => Program::Command,
        None => {
            return Err(misuse(
                "run what? claude, codex, shell, or a program after --".to_owned(),
            ));
        }
    };
    if run.subscription && run.program.provider().is_none() {
        return Err(misuse("--subscription is for claude and codex".to_owned()));
    }
    if run.agent_version.is_some() && run.program.provider().is_none() {
        return Err(misuse("--agent-version is for claude and codex".to_owned()));
    }
    if run.setup_user.is_some() && run.setup.is_none() {
        return Err(misuse(
            "--setup-user is for the script of --setup. In moat.toml it is user in [setup]".to_owned(),
        ));
    }
    Ok(Command::Run(Box::new(run)))
}

/// Reads `NAME=HOST` or `NAME=HOST:HEADER`.
fn secret(arg: &str) -> Result<SecretArg, String> {
    // It could be the value that somebody has put here, so it is not repeated.
    let wrong = "--secret takes the name of a variable and the host it is for, such as MISTRAL_API_KEY=api.mistral.ai";
    let (name, host) = arg.split_once('=').ok_or(wrong)?;
    let is_name = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let (host, header) = match host.split_once(':') {
        Some((host, header)) => (host, Some(header.to_owned())),
        None => (host, None),
    };
    match HostName::parse(host) {
        Some(host) if is_name => Ok(SecretArg {
            name: name.to_owned(),
            host: host.as_str().to_owned(),
            header,
        }),
        _ => Err(wrong.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    fn run_with(args: &[&str]) -> (u8, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(args.iter().map(OsString::from), &mut out, &mut err);
        (
            code,
            String::from_utf8(out).expect("stdout is UTF-8"),
            String::from_utf8(err).expect("stderr is UTF-8"),
        )
    }

    #[test]
    fn exit_code_and_output() {
        struct Case {
            args: &'static [&'static str],
            code: u8,
            out: &'static str,
            err: &'static str,
        }
        let version: &str = concat!("moat ", env!("CARGO_PKG_VERSION"), "\n");
        let unknown = "moat: unknown argument 'fly'\n\nRun 'moat --help' for usage.\n";
        let agent = "moat: unknown agent 'cat': there are claude, codex and shell. Another program comes after --\n\n\
                     Run 'moat run --help' for usage.\n";
        #[rustfmt::skip]
        let cases = [
            Case { args: &[], code: EXIT_OK, out: USAGE, err: "" },
            Case { args: &["--help"], code: EXIT_OK, out: USAGE, err: "" },
            Case { args: &["-h"], code: EXIT_OK, out: USAGE, err: "" },
            Case { args: &["--version"], code: EXIT_OK, out: version, err: "" },
            Case { args: &["-V"], code: EXIT_OK, out: version, err: "" },
            Case { args: &["run", "--help"], code: EXIT_OK, out: USAGE_RUN, err: "" },
            Case { args: &["run", "claude", "-h"], code: EXIT_OK, out: USAGE_RUN, err: "" },
            Case { args: &["fly"], code: EXIT_USAGE, out: "", err: unknown },
            Case { args: &["run", "cat"], code: EXIT_USAGE, out: "", err: agent },
        ];
        for case in cases {
            let (code, out, err) = run_with(case.args);
            assert_eq!(code, case.code, "exit code for {:?}", case.args);
            assert_eq!(out, case.out, "stdout for {:?}", case.args);
            assert_eq!(err, case.err, "stderr for {:?}", case.args);
        }
    }

    #[test]
    fn arguments_of_run() {
        let parse = |args: &[&str]| parse(args.iter().map(OsString::from));
        let strings = |list: &[&str]| list.iter().map(|&s| s.to_owned()).collect::<Vec<_>>();
        assert_eq!(parse(&["run", "claude"]), Ok(Command::Run(Box::default())));
        let want = RunArgs {
            program: Program::Codex,
            presets: strings(&["npm", "github-read"]),
            allowed: strings(&["a.example.com", "*.example.net"]),
            secrets: vec![
                SecretArg {
                    name: "A_KEY".to_owned(),
                    host: "a.example.com".to_owned(),
                    header: None,
                },
                SecretArg {
                    name: "B".to_owned(),
                    host: "b.example.net".to_owned(),
                    header: Some("X-Key".to_owned()),
                },
            ],
            image: Some("oci:/a=b".to_owned()),
            subscription: true,
            detach: true,
            trust_policy: true,
            setup: Some("./a=b.sh".to_owned()),
            setup_user: Some("0:adm".to_owned()),
            agent_version: Some("0.180.0".to_owned()),
            out: strings(&["dist", "a/b"]),
            out_dir: Some("../x".to_owned()),
            out_max: Some(5_000_000_000),
            rev: Some("moat/4be1c0".to_owned()),
            name: Some("fix-login".parse().expect("a name")),
            args: strings(&["-p", "--image=x", "--"]),
        };
        for args in [
            "run --policy npm,github-read --allow a.example.com --allow *.example.net --secret A_KEY=a.example.com \
             --secret B=b.example.net:X-Key --image oci:/a=b --subscription -d --trust-policy --setup ./a=b.sh --setup-user 0:adm \
             --agent-version 0.180.0 --out dist/ --out ./a/b --out-dir ../x --out-max 5GB --rev moat/4be1c0 --name fix-login \
             codex -- -p --image=x --",
            "run codex --policy=npm --policy=github-read --allow=a.example.com --allow=*.example.net \
             --secret=A_KEY=A.example.com --secret=B=b.example.net:X-Key --image=oci:/a=b --subscription --detach --trust-policy \
             --setup=./a=b.sh --setup-user=0:adm --agent-version=0.180.0 --out=dist --out=a/b/ --out-dir=../x --out-max=5GB \
             --rev=moat/4be1c0 --name=fix-login -- -p --image=x --",
        ] {
            let args: Vec<_> = args.split_whitespace().collect();
            assert_eq!(parse(&args), Ok(Command::Run(Box::new(want.clone()))), "{args:?}");
        }
        for (args, program, rest) in [
            ("run shell", Program::Shell, &[][..]),
            ("run shell -- -c true", Program::Shell, &["-c", "true"]),
            ("run -- npm test", Program::Command, &["npm", "test"]),
            ("run -- claude", Program::Command, &["claude"]),
        ] {
            let args: Vec<_> = args.split(' ').collect();
            let want = RunArgs {
                program,
                args: strings(rest),
                ..RunArgs::default()
            };
            assert_eq!(parse(&args), Ok(Command::Run(Box::new(want))), "{args:?}");
        }
        for (args, what) in [
            ("run", "run what?"),
            ("run --", "run what?"),
            ("run claude -p", "unknown option '-p'"),
            ("run claude fix", "come after --"),
            ("run claude --image", "needs a value"),
            ("run claude --subscription=yes", "takes no value"),
            ("run claude --detach=yes", "takes no value"),
            ("run shell --subscription", "for claude and codex"),
            ("run --subscription -- npm", "for claude and codex"),
            ("run claude --agent-version", "needs a value"),
            ("run claude --agent-version npm:evil@1", "neither a whole version"),
            ("run shell --agent-version latest", "for claude and codex"),
            ("run --agent-version latest -- claude", "for claude and codex"),
            ("run claude --out ../x", "not the path"),
            ("run claude --out .", "not the path"),
            ("run claude --out /etc", "not the path"),
            ("run claude --out-max much", "not a size"),
            ("run claude --out-max none", "not a size"),
            ("run claude --rev", "needs a value"),
            ("run claude --name", "needs a value"),
            ("run claude --name Fix", "a name has lowercase letters"),
            ("run claude --name=", "a name has lowercase letters"),
            ("run claude --name prune", "is a command"),
            ("run claude --name facade", "the six digits of a session"),
            ("run claude --setup", "needs a value"),
            ("run claude --setup-user root", "is for the script of --setup"),
            ("run claude --setup a --setup-user a/b", "not a user"),
            ("run shell --secret hunter2", "--secret takes"),
            ("run shell --secret hunter2=", "--secret takes"),
            ("run shell --secret A=10.0.0.1", "--secret takes"),
            ("run shell --secret hunter-2=a.example.com", "--secret takes"),
        ] {
            let args: Vec<_> = args.split(' ').collect();
            let misuse = parse(&args).expect_err("misuse");
            assert!(misuse.what.contains(what), "{args:?}: {}", misuse.what);
            assert!(!misuse.what.contains("hunter"), "{}", misuse.what);
        }
    }

    #[test]
    fn arguments_of_the_commands_for_a_session() {
        let parse = |args: &str| parse(args.split(' ').map(OsString::from));
        let session = || Some("3f9a2c".to_owned());
        let shell = || ["sh", "-c", "--"].map(str::to_owned).to_vec();
        for (args, want) in [
            ("ls", Command::List { all: false }),
            ("ls --all", Command::List { all: true }),
            ("ls -h", Command::Help(USAGE_LS)),
            ("attach", Command::Attach(None)),
            ("attach 3f9a2c", Command::Attach(session())),
            ("attach --help", Command::Help(USAGE_ATTACH)),
            ("exec", Command::Exec(None, Vec::new())),
            ("exec 3f9a2c", Command::Exec(session(), Vec::new())),
            ("exec -- sh -c --", Command::Exec(None, shell())),
            ("exec 3f9a2c -- sh -c --", Command::Exec(session(), shell())),
            ("pull 3f9a2c", Command::Pull(session())),
            (
                "get 3f9a2c dist/ ./a",
                Command::Get(GetArgs {
                    session: "3f9a2c".to_owned(),
                    paths: vec!["dist".to_owned(), "a".to_owned()],
                    ..GetArgs::default()
                }),
            ),
            (
                "get --out-dir=x 3f9a2c --out-max 1kB -- -a",
                Command::Get(GetArgs {
                    session: "3f9a2c".to_owned(),
                    paths: vec!["-a".to_owned()],
                    dir: Some("x".to_owned()),
                    max_bytes: Some(1000),
                }),
            ),
            ("get -h", Command::Help(USAGE_GET)),
            ("outputs", Command::Outputs),
            ("outputs -h", Command::Help(USAGE_OUTPUTS)),
            ("outputs prune", Command::PruneOutputs(30)),
            ("outputs prune --older-than 0", Command::PruneOutputs(0)),
            ("outputs prune -h", Command::Help(USAGE_PRUNE_OUTPUTS)),
            ("stop", Command::Stop(None)),
            ("log", Command::Log(LogArgs::default())),
            (
                "log --denied 3f9a2c --json --follow",
                Command::Log(LogArgs {
                    session: session(),
                    denied: true,
                    follow: true,
                    json: true,
                }),
            ),
            ("log 3f9a2c -h", Command::Help(USAGE_LOG)),
            ("log prune", Command::PruneLogs(30)),
            ("log prune --older-than 7", Command::PruneLogs(7)),
            ("log prune --older-than=0", Command::PruneLogs(0)),
            ("log prune --help", Command::Help(USAGE_PRUNE)),
            ("images", Command::Images),
            ("images prune", Command::PruneImages),
            ("images -h", Command::Help(USAGE_IMAGES)),
            ("sign-ins", Command::SignIns),
            ("sign-ins forget", Command::ForgetSignIns),
            ("sign-ins forget -h", Command::Help(USAGE_SIGN_INS)),
            ("web", Command::Web(Vec::new())),
            ("web --help", Command::Web(vec!["--help".into()])),
            ("images prune --help", Command::Help(USAGE_IMAGES)),
        ] {
            assert_eq!(parse(args), Ok(want), "{args:?}");
        }
        for (args, what) in [
            ("ls 3f9a2c", "unknown argument"),
            ("attach -f", "unknown option '-f'"),
            ("attach a b", "only one session"),
            ("get", "takes a session"),
            ("get 3f9a2c", "takes a session"),
            ("get 3f9a2c ..", "not the path"),
            ("get 3f9a2c a --out-dir", "needs a value"),
            ("get 3f9a2c a --all", "unknown option '--all'"),
            ("outputs 3f9a2c", "unknown argument"),
            ("outputs prune 3f9a2c", "unknown argument"),
            ("stop -- a", "unknown option '--'"),
            ("log a prune", "only one session"),
            ("log --older-than 7", "unknown option '--older-than'"),
            ("log prune 3f9a2c", "unknown argument '3f9a2c'"),
            ("log prune --older-than", "needs a value"),
            ("log prune --older-than -1", "not a number of days"),
            ("log prune --older-than 7d", "not a number of days"),
            ("exec 3f9a2c sh", "comes after --"),
            ("images claude", "unknown argument 'claude'"),
            ("images prune claude", "unknown argument 'claude'"),
            ("images --all", "unknown argument '--all'"),
            ("images prune prune", "unknown argument 'prune'"),
            ("sign-ins claude", "unknown argument 'claude'"),
        ] {
            let misuse = parse(args).expect_err("misuse");
            assert!(misuse.what.contains(what), "{args:?}: {}", misuse.what);
        }
    }

    #[test]
    fn failed_write_is_reported() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let code = run([OsString::from("--version")], &mut Closed, &mut Vec::new());
        assert_eq!(code, EXIT_IO);
    }
}
