//! Command line handling for `moat`.
//!
//! The commands planned for the first release are in `docs/concept.md`; so far there are
//! `moat run claude` and what goes with it.

use std::ffi::OsString;
use std::io::Write;

use moatvm_session::NETWORK_PROCESS;

use crate::run::{self, RunArgs, SESSION_PROCESS};
use crate::sessions::{self, say};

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
  run <AGENT>       Run an agent on a clone of the current repository
  ls                List the running sessions
  attach [SESSION]  Show a running agent on this terminal
  exec [SESSION]    Run a program in the VM of a session, or a shell
  pull [SESSION]    Fetch the commits an agent has made so far
  stop [SESSION]    End an agent and fetch its work

Options:
  -h, --help        Print this help
  -V, --version     Print the version

Moat is in early development. See https://github.com/moatvm/moat for the plan.
";

const USAGE_RUN: &str = "\
Run an agent in a microVM, on a clone of the current repository. Its commits come back as a branch.

Usage: moat run [OPTIONS] claude [-- <ARGS>...]

Arguments:
  <ARGS>...             Passed on to the agent, for example: -- -p \"Fix the failing tests\"

Options:
      --policy <PRESETS>  Allow more than moat.toml does: a list of presets such as npm,github-read
      --subscription      Sign in to Claude inside the VM instead of using ANTHROPIC_API_KEY
      --image <IMAGE>     Use another image: a name in a registry, or oci:<DIRECTORY>
  -h, --help              Print this help

Environment:
  ANTHROPIC_API_KEY  The key for the Anthropic API. The VM gets a placeholder; the proxy puts in the key.
  MOAT_STATE_DIR     Images and session logs, default ~/.local/state/moat, and on macOS
                     ~/Library/Application Support/moat
  MOAT_LIB_DIR       The image and what makes a disk of it, default ../lib/moat next to the program
  MOAT_KEY           The key that opens Moat's menu, such as ctrl-], or none; default ctrl-q

On a terminal the session goes on if you leave it (Ctrl-Q, then d) or close the window: moat attach shows it again.

On Linux the VM comes from the service moat-vmd, for members of the group moat. Moat itself needs no root.
";

const USAGE_LS: &str = "\
List the running sessions.

Usage: moat ls
";

const USAGE_ATTACH: &str = "\
Show a running agent on this terminal. If it is shown on another one, it leaves that.

Usage: moat attach [SESSION]

Arguments:
  [SESSION]  The name from moat ls, or the start of it. Not needed if only one is running

Ctrl-Q opens Moat's menu: d leaves the agent and lets it go on, s stops it. MOAT_KEY sets another key.
";

const USAGE_EXEC: &str = "\
Run a program in the VM of a session, next to the agent and with the same user, directory and network.

Usage: moat exec [SESSION] [-- <COMMAND>...]

Arguments:
  [SESSION]     The name from moat ls, or the start of it. Not needed if only one is running
  <COMMAND>...  The program and its arguments; default a shell
";

const USAGE_PULL: &str = "\
Fetch the commits an agent has made so far, as the branch moat/<SESSION>. The agent goes on.

Usage: moat pull [SESSION]

Arguments:
  [SESSION]  The name from moat ls, or the start of it. Not needed if only one is running
";

const USAGE_STOP: &str = "\
End an agent, fetch its work and end its VM.

Usage: moat stop [SESSION]

Arguments:
  [SESSION]  The name from moat ls, or the start of it. Not needed if only one is running
";

/// What the arguments ask for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help(&'static str),
    Version,
    Run(RunArgs),
    /// Not for users: see [`run::session_process`].
    SessionProcess,
    /// Not for users either: the network of a VM on macOS.
    NetworkProcess,
    List,
    Attach(Option<String>),
    Exec(Option<String>, Vec<String>),
    Pull(Option<String>),
    Stop(Option<String>),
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
                Command::Run(args) => run::run(args),
                Command::SessionProcess => run::session_process(),
                Command::NetworkProcess => run::network_process(),
                Command::List => sessions::list(out),
                Command::Attach(session) => sessions::attach(session.as_deref()),
                Command::Exec(session, args) => sessions::exec(session.as_deref(), args),
                Command::Pull(session) => sessions::pull(session.as_deref()),
                Command::Stop(session) => sessions::stop(session.as_deref()),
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
        Some("ls") => match parse_session(args, "moat ls", false)? {
            None => Ok(Command::Help(USAGE_LS)),
            Some((None, _)) => Ok(Command::List),
            Some((Some(what), _)) => Err(Misuse {
                what: format!("unknown argument '{what}'"),
                help: "moat ls",
            }),
        },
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
    let (mut run, mut agent) = (RunArgs::default(), None);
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
            "--image" => run.image = Some(take()?),
            "--subscription" => run.subscription = true,
            _ if name.starts_with('-') => return Err(misuse(format!("unknown option '{name}'"))),
            _ if agent.is_none() => agent = Some(arg.clone()),
            _ => return Err(misuse(format!("'{arg}': arguments for the agent come after --"))),
        }
        if value.is_some() {
            return Err(misuse(format!("{name} takes no value")));
        }
    }
    match agent.as_deref() {
        Some("claude") => Ok(Command::Run(run)),
        Some(other) => Err(misuse(format!("unknown agent '{other}': so far there is only claude"))),
        None => Err(misuse("which agent? So far there is only claude".to_owned())),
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
        let agent = "moat: unknown agent 'cat': so far there is only claude\n\nRun 'moat run --help' for usage.\n";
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
        assert_eq!(parse(&["run", "claude"]), Ok(Command::Run(RunArgs::default())));
        let want = RunArgs {
            presets: strings(&["npm", "github-read"]),
            image: Some("oci:/a=b".to_owned()),
            subscription: true,
            args: strings(&["-p", "--image=x", "--"]),
        };
        for args in [
            "run --policy npm,github-read --image oci:/a=b --subscription claude -- -p --image=x --",
            "run claude --policy=npm --policy=github-read --image=oci:/a=b --subscription -- -p --image=x --",
        ] {
            let args: Vec<_> = args.split(' ').collect();
            assert_eq!(parse(&args), Ok(Command::Run(want.clone())), "{args:?}");
        }
        for (args, what) in [
            ("run", "which agent"),
            ("run -- claude", "which agent"),
            ("run claude -p", "unknown option '-p'"),
            ("run claude fix", "come after --"),
            ("run claude --image", "needs a value"),
            ("run claude --subscription=yes", "takes no value"),
        ] {
            let args: Vec<_> = args.split(' ').collect();
            let misuse = parse(&args).expect_err("misuse");
            assert!(misuse.what.contains(what), "{args:?}: {}", misuse.what);
        }
    }

    #[test]
    fn arguments_of_the_commands_for_a_session() {
        let parse = |args: &str| parse(args.split(' ').map(OsString::from));
        let session = || Some("3f9a2c".to_owned());
        let shell = || ["sh", "-c", "--"].map(str::to_owned).to_vec();
        for (args, want) in [
            ("ls", Command::List),
            ("ls -h", Command::Help(USAGE_LS)),
            ("attach", Command::Attach(None)),
            ("attach 3f9a2c", Command::Attach(session())),
            ("attach --help", Command::Help(USAGE_ATTACH)),
            ("exec", Command::Exec(None, Vec::new())),
            ("exec 3f9a2c", Command::Exec(session(), Vec::new())),
            ("exec -- sh -c --", Command::Exec(None, shell())),
            ("exec 3f9a2c -- sh -c --", Command::Exec(session(), shell())),
            ("pull 3f9a2c", Command::Pull(session())),
            ("stop", Command::Stop(None)),
        ] {
            assert_eq!(parse(args), Ok(want), "{args:?}");
        }
        for (args, what) in [
            ("ls 3f9a2c", "unknown argument"),
            ("attach -f", "unknown option '-f'"),
            ("attach a b", "only one session"),
            ("stop -- a", "unknown option '--'"),
            ("exec 3f9a2c sh", "comes after --"),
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
