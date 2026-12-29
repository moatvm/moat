//! Runs the steps of the [setup](crate::agent::setup), which come before the agent.

use std::sync::Arc;
use std::time::Duration;

use moatvm_log::{Event, Log};
use moatvm_proto::host::{Dial, Guest};
use moatvm_proto::{Exec, Exit};

use crate::agent::setup::{Origin, Script, Step, USERS_DIR, USERS_SCRIPT};
use crate::attach::server::Server;
use crate::terminal::signals::Signals;
use crate::terminal::streams::{Streams, attach};
use crate::{Error, Result, workspace};

/// Removes a directory. Arguments: the path.
const REMOVE: &str = r#"rm -rf "$1""#;
/// Gives the workspace back to the agent after a script of somebody else. What Git has written there as root would keep the
/// agent from committing. Symlinks are not followed. Arguments: the directory, the user of the image.
const GIVE_BACK: &str = r#"chown -hR "${2:-0}" "$1""#;
/// How long it may take to get there.
const COPY: Duration = Duration::from_secs(60);

/// What a shell exits with when it was ended with Ctrl-C.
const INTERRUPTED: u8 = 130;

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
            attach(guest, exec, signals, Streams::Aside)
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
