//! Shell scripts in the guest that prepare something for the agent, or for its work to come back.

use std::time::Duration;

use moatvm_proto::host::{Dial, Guest, Limits};
use moatvm_proto::{Exec, printable};

use super::{GUEST_DIR, LONG};
use crate::{Error, Result};

/// How long the guest may take to kill its processes. A guest that is out of memory needs some seconds.
const STOP_TIME: Duration = Duration::from_secs(60);
/// How much of what a script in the guest prints is accepted.
const MAX_SAID: u64 = 1 << 20;
/// Exit code of `collect.sh` if there is nothing new.
const NOTHING_NEW: u8 = 3;
/// Makes the workspace directory, as root in the guest. Arguments: directory, user. The reserve is space that the agent
/// cannot use up, because packing its work needs some.
const MAKE_DIR: &str =
    r#"mkdir -p "$1" && chown "${2:-0}" "$1" && { fallocate -l 256M /.moat-reserve 2>/dev/null || true; }"#;
/// Ends what the agent left running, so that nothing changes the files any more. As root: a user with too many processes
/// could not even start this. `kill -1` leaves out the shell itself, and the kernel leaves out PID 1. Then it frees the
/// space from [`MAKE_DIR`].
const STOP: &str = "kill -KILL -1 2>/dev/null; rm -f /.moat-reserve";

/// What a script in the guest has done.
pub(super) struct Done {
    /// False if it says that there is nothing new.
    pub any: bool,
    /// What it has printed, as the guest sent it.
    pub said: String,
}

/// Runs a shell script in the guest, with the user and the environment of `like`.
pub(super) fn run<D: Dial>(
    guest: &Guest<D>,
    like: &Exec,
    cwd: &str,
    script: &str,
    args: &[&str],
    time: Duration,
) -> std::result::Result<Done, String> {
    let mut words = vec!["sh", "-c", script, "moat"];
    words.extend(args);
    let exec = Exec {
        args: words.into_iter().map(str::to_owned).collect(),
        cwd: cwd.to_owned(),
        tty: None,
        ..like.clone()
    };
    let limits = Limits { bytes: MAX_SAID, time };
    let done = guest.run(&exec, limits).map_err(|e| e.to_string())?;
    match done.exit.code {
        code @ (0 | NOTHING_NEW) => Ok(Done {
            any: code == 0,
            said: String::from_utf8_lossy(&done.stdout).into_owned(),
        }),
        code => {
            let said = String::from_utf8_lossy(&done.stderr);
            let what = match code {
                // What a shell says about a command that it does not find.
                127 => "the image lacks a program that Moat needs (docs/agents.md)".to_owned(),
                _ => format!("exit code {code} in the guest"),
            };
            Err(format!("{what}: {}", printable(said.trim())))
        }
    }
}

/// Makes the directory for the workspace, for the user of `agent`.
pub(crate) fn make_dir<D: Dial>(guest: &Guest<D>, agent: &Exec) -> Result<()> {
    prepare(guest, &Exec::default(), MAKE_DIR, &[GUEST_DIR, &agent.user])
}

/// Writes a file that everybody can read, as the user of `like`, unless the image has one there.
pub(crate) fn write_default<D: Dial>(guest: &Guest<D>, like: &Exec, path: &str, content: &str) -> Result<()> {
    let script = r#"if [ ! -e "$1" ]; then mkdir -p "${1%/*}"; printf '%s' "$2" >"$1"; chmod 644 "$1"; fi"#;
    prepare(guest, like, script, &[path, content])
}

/// Kills everything in the guest but `moat-init`.
pub(crate) fn stop<D: Dial>(guest: &Guest<D>) -> Result<()> {
    run(guest, &Exec::default(), "/", STOP, &[], STOP_TIME)
        .map(drop)
        .map_err(|e| Error::Guest(format!("stop what runs in the guest: {e}")))
}

/// Runs a shell script in the guest that prepares something for the agent.
pub(crate) fn prepare<D: Dial>(guest: &Guest<D>, agent: &Exec, script: &str, args: &[&str]) -> Result<()> {
    run(guest, agent, "/", script, args, LONG)
        .map(drop)
        .map_err(|e| Error::Guest(format!("prepare the guest: {e}")))
}
