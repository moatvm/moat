//! Puts the parts together, in the order in which they depend on each other.

mod denials;
mod environment;
mod pulse;
pub(crate) mod start;
pub(crate) mod steps;
mod timezone;
mod vm;

use std::fs::{self, File};
use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use moatvm_log::{Event, Log};
use moatvm_policy::Policy;
use moatvm_proto::host::{Dial, Guest};
use moatvm_proto::{Exec, Exit};
use moatvm_rootfs::{Image, Reference};
use moatvm_vm::Counters;
use tokio::runtime::Runtime;

use self::denials::DenialLog;
#[cfg(target_os = "macos")]
use self::pulse::Pulse;
use self::vm::{Kept, Vm};
use crate::agent::Agent;
use crate::agent::setup::{Script, Step};
use crate::agent::sign_ins::{Keeper, SignIn};
use crate::attach::server::Server;
use crate::output::{self, Fetched, Target, Unpacked, Wanted};
use crate::state::SessionDir;
use crate::state::label::Label;
use crate::terminal::signals::Signals;
use crate::terminal::streams::Streams;
use crate::workspace::{self, GUEST_DIR, Imported, Repository};
use crate::{Error, Result, terminal, user};

/// How long a command that uses the VM right now can hold up its end. Requests to the guest take at most 10 s.
const LAST_USE: Duration = Duration::from_secs(15);

/// The image of every session that names no other one: Debian with Git, Node, Python and a C compiler, and without an agent
/// (`images/Dockerfile`), for x86_64 and arm64. Its digest is part of the program, so whoever has the registry can only
/// refuse to deliver it. `docs/release.md` says how a new one is published.
pub const BASE_IMAGE: &str =
    "ghcr.io/moatvm/base:20261227-2@sha256:f72a3ddaff08636c7ea89b5bb088539cf6ea9bae4905e4e64f074f7b4514224f";

/// What sessions need of this machine.
#[derive(Clone, Debug)]
pub struct Machine {
    /// Moat's own directory in the user's home: images, results on their way and logs, and on macOS the disks of VMs.
    pub state: PathBuf,
    /// The directory with `mke2fs`, `moat-init` and on macOS `vmlinux`.
    pub parts: PathBuf,
    /// Where `moat-vmd` listens, which makes the VMs.
    #[cfg(not(target_os = "macos"))]
    pub service: PathBuf,
    /// The program `moat`, which is started again for the network of the VM.
    #[cfg(target_os = "macos")]
    pub program: PathBuf,
}

/// One session.
#[derive(Debug)]
pub struct Spec {
    /// What the user calls the session.
    pub label: Option<Label>,
    pub image: Reference,
    pub agent: Agent,
    /// If the agent has to be installed, it also gets what that needs.
    pub policy: Policy,
    pub repository: Repository,
    /// What runs in the VM before the agent, in this order.
    pub scripts: Vec<Script>,
    /// Where the agent finds that the user has signed in, and leaves it for the next session.
    pub sign_in: Option<SignIn>,
    /// Files of the workspace that come back besides the commits.
    pub outputs: Option<Wanted>,
}

/// How a session went.
#[derive(Debug)]
pub struct Outcome {
    /// What the agent brought, if it brought anything, or why that could not be taken over.
    pub result: Result<Option<Imported>>,
    /// What of the agent's work did not come back, in words for the user.
    pub left_behind: Vec<String>,
    /// The files that were wanted, if any were.
    pub outputs: Option<Result<Unpacked>>,
    /// Whether the VM could be ended.
    pub ended: Result<()>,
    pub log: PathBuf,
}

/// Opens vsock connections into the VM of the session.
struct Dialer(Arc<Vm>);

impl Dial for Dialer {
    fn dial(&self, port: u32) -> io::Result<UnixStream> {
        self.0.connect(port)
    }
}

/// The way into the VM for others. Dropping it closes it, because an open one keeps the VM alive.
struct Door(Arc<Server>);

impl Drop for Door {
    fn drop(&mut self) {
        self.0.disconnect();
    }
}

/// A running VM with everything the agent needs. The fields are dropped from top to bottom: first the VM ends, then
/// what it could reach.
pub struct Session {
    #[cfg(target_os = "macos")]
    pulse: Option<Pulse>,
    server: Door,
    guest: Arc<Guest<Dialer>>,
    vm: Arc<Vm>,
    _kept: Option<Kept>,
    denials: DenialLog,
    signals: Signals,
    runtime: Runtime,
    log: Arc<Log>,
    dir: SessionDir,
    /// Nobody removes it as long as it is here. The VM does not need it, but somebody may want the same one soon.
    image: Image,
    repository: Repository,
    /// The agent, without a terminal. Other programs in the guest run in the same way.
    exec: Exec,
    /// What has to happen before it can run.
    setup: Vec<Step>,
    /// For the sign-in, if the VM has the disk with it.
    keeper: Option<Keeper>,
    /// Whether the agent has got it. Otherwise what is on the disk stays as it is.
    handed_over: bool,
    outputs: Option<Wanted>,
    /// Where Moat keeps everything.
    state: PathBuf,
    exit: Option<Exit>,
}

/// What [`Session::start`] tells whoever watches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress<'a> {
    /// This takes some time, and what was before it is done.
    Step(&'a str),
    /// Something that has happened.
    Note(&'a str),
}

impl Session {
    /// The branch for the result, in the VM as well as in the user's repository.
    pub fn branch(&self) -> String {
        self.dir.names().branch()
    }

    /// Where the session log is.
    pub fn log(&self) -> &Path {
        &self.dir.log
    }

    /// Installs the agent if the image does not have it, and runs the scripts. It comes before [`Session::run`]. If it
    /// fails, the session has ended: there is no agent, and so no work of it.
    pub fn set_up(self) -> Result<Self> {
        let server = &self.server.0;
        self.signals.set_up(true);
        let result = steps::run(&self.setup, &self.exec, server, &self.guest, &self.signals, &self.log);
        self.signals.set_up(false);
        match result {
            Ok(()) => Ok(self),
            Err(e) => {
                server.end_terminal();
                self.abandon();
                Err(e)
            }
        }
    }

    /// Ends the VM without a look at what is in it. The log still says what the setup has tried.
    fn abandon(self) {
        let Self {
            #[cfg(target_os = "macos")]
            pulse,
            guest,
            vm,
            denials,
            runtime,
            signals,
            log,
            server,
            ..
        } = self;
        #[cfg(target_os = "macos")]
        drop(pulse);
        drop(server);
        let (counters, _) = end_vm(guest, vm, denials);
        drop(signals);
        runtime.shutdown_timeout(Duration::from_secs(1));
        if let Ok(counters) = counters {
            let _ = log.record(&counters.event());
        }
        let _ = log.record(&Event::End {
            exit: None,
            branch: None,
            commit: None,
            failed: false,
        });
    }

    /// Runs the agent until it ends: on the terminal of the [`Server`] if it has one, or else on the terminal and the
    /// streams of this process.
    pub fn run(&mut self) -> Result<Exit> {
        let server = &self.server.0;
        // Not before: the scripts of the setup have no use for it.
        if let Some(keeper) = &self.keeper {
            match keeper.hand_over(&self.guest, &self.exec) {
                Ok(opened) => {
                    self.handed_over = true;
                    if !opened {
                        server.say(
                            "the key for the sign-in that is kept does not fit any more, or somebody has changed it. Sign in \
                             again, and that is kept",
                        );
                    }
                }
                Err(e) => server.say(&format!("the sign-in from before is not there: {e}")),
            }
        }
        let exit = if server.has_terminal() {
            server.run_agent(&self.guest, &self.exec, &self.signals)?
        } else {
            server.runs();
            let mut exec = self.exec.clone();
            if terminal::interactive() {
                exec.tty = Some(terminal::size());
                exec.env.extend(terminal::environment());
            }
            terminal::streams::attach(&self.guest, &exec, &self.signals, Streams::Ours)?
        };
        self.exit = Some(exit);
        Ok(exit)
    }

    /// Fetches the agent's work, ends the VM and takes the work over as a branch.
    pub fn finish(self) -> Result<Outcome> {
        let Self {
            #[cfg(target_os = "macos")]
            pulse,
            guest,
            vm,
            _kept,
            denials,
            runtime,
            // After the runtime, so that it is dropped before it: it has timers there.
            signals,
            log,
            dir,
            image: _image,
            server,
            repository,
            exec,
            setup: _,
            keeper,
            handed_over,
            outputs,
            state,
            exit,
        } = self;
        signals.unwatch();
        #[cfg(target_os = "macos")]
        drop(pulse);
        drop(server);
        let branch = dir.names().branch();

        let failed = |e| Error::io("prepare for the result", e);
        let import = dir.work.join("import");
        user::private_dir(&import).map_err(failed)?;
        let bundle = import.join("result.bundle");
        let mut file = File::create_new(&bundle).map_err(failed)?;
        // If something survives this, it can only spoil the agent's own work.
        let _ = workspace::stop(&guest);
        let collected = repository.collect(
            &guest,
            &exec,
            outputs.as_ref().map_or(&[], |outputs| outputs.paths()),
            &mut file,
        );
        drop(file);
        let mut left_behind = Vec::new();
        if let Some(keeper) = keeper.filter(|_| handed_over)
            && let Err(e) = keeper.take_back(&guest, &exec)
        {
            left_behind.push(format!("the sign-in is not kept: {e}"));
        }

        let archive = dir.work.join("output.tar");
        let fetched = outputs
            .as_ref()
            .map(|wanted| fetch_outputs(&vm, &signals, &exec, wanted, &archive));

        // The guest is not needed any more, so it is gone before anybody looks at what it sent.
        let (counters, ended) = end_vm(guest, vm, denials);

        let imported = collected.and_then(|collected| {
            left_behind.extend(collected.left_behind);
            if !collected.any {
                return Ok(None);
            }
            repository.import(&bundle, &import, &branch).map_err(|e| {
                // Better a file that needs a closer look than work that is lost.
                let kept = dir.log.with_extension("bundle");
                match fs::rename(&bundle, &kept) {
                    Ok(()) => Error::Workspace(format!("{e}\nWhat the agent sent is in {}", kept.display())),
                    Err(_) => e,
                }
            })
        });

        let outputs = outputs.zip(fetched).map(|(wanted, fetched)| {
            let fetched = fetched?;
            let (target, moved) = Target::for_end(&state, &dir.name, &wanted)?;
            signals.also_remove(target.unfinished().to_owned());
            left_behind.extend(moved);
            output::unpack(&fetched, &wanted, target)
        });

        drop(signals);
        runtime.shutdown_timeout(Duration::from_secs(1));

        let result = imported.as_ref().ok().and_then(Option::as_ref);
        // What the session did is done; a full log changes nothing about it.
        if let Ok(counters) = counters {
            let _ = log.record(&counters.event());
        }
        if let Some(outputs) = &outputs {
            record_outputs(&log, outputs.as_ref().ok());
        }
        let _ = log.record(&Event::End {
            exit: exit.map(|exit| exit.code),
            branch: result.map(|result| result.branch.as_str()),
            commit: result.map(|result| result.commit.as_str()),
            failed: imported.is_err(),
        });
        Ok(Outcome {
            result: imported,
            left_behind,
            outputs,
            ended: ended.map_err(Error::from),
            log: dir.log.clone(),
        })
    }
}

/// Fetches the files that are wanted. The guest can take its time with them, and the agent's work is not in the user's
/// repository yet. So a signal gives up these files only: it closes the connection.
fn fetch_outputs(vm: &Arc<Vm>, signals: &Signals, exec: &Exec, wanted: &Wanted, archive: &Path) -> Result<Fetched> {
    // `None` once they are given up.
    let connections = Arc::new(Mutex::new(Some(Vec::<UnixStream>::new())));
    let guest = Guest::new({
        let (vm, connections) = (Arc::clone(vm), Arc::clone(&connections));
        move |port| {
            let stream = vm.connect(port)?;
            let mut connections = connections.lock().unwrap_or_else(PoisonError::into_inner);
            let connections = connections.as_mut().ok_or(io::ErrorKind::ConnectionAborted)?;
            connections.push(stream.try_clone()?);
            Ok(stream)
        }
    });
    signals.optional(move || {
        let connections = connections.lock().unwrap_or_else(PoisonError::into_inner).take();
        for connection in connections.into_iter().flatten() {
            let _ = connection.shutdown(Shutdown::Both);
        }
    });
    let fetched = output::fetch(&guest, exec, GUEST_DIR, wanted, archive);
    signals.unwatch();
    fetched
}

/// `None` if nothing could be fetched or unpacked.
fn record_outputs(log: &Log, outputs: Option<&Unpacked>) {
    let nothing = Unpacked::default();
    let of = outputs.unwrap_or(&nothing);
    let [paths, missing] = [&of.paths, &of.missing].map(|paths| paths.iter().map(String::as_str).collect::<Vec<_>>());
    let _ = log.record(&Event::Output {
        paths: &paths,
        missing: &missing,
        directory: of.dir.as_ref().map(|dir| dir.to_string_lossy()).as_deref(),
        files: of.files,
        bytes: of.bytes,
        left_out: of.left_out,
        failed: outputs.is_none_or(|outputs| outputs.incomplete.is_some()),
    });
}

/// Ends the VM, and returns what its firewall has stopped and whether the VM could be ended.
fn end_vm(guest: Arc<Guest<Dialer>>, vm: Arc<Vm>, denials: DenialLog) -> (io::Result<Counters>, moatvm_vm::Result<()>) {
    let counters = vm.counters();
    drop(guest);
    let ended = last(vm).map_or(Ok(()), Vm::kill);
    denials.stop();
    (counters, ended)
}

/// Waits until nobody else uses this any more. Then it is dropped here and not somewhere else at some time.
fn last<T>(mut shared: Arc<T>) -> Option<T> {
    let until = Instant::now() + LAST_USE;
    loop {
        match Arc::try_unwrap(shared) {
            Ok(inner) => return Some(inner),
            Err(_) if Instant::now() > until => return None,
            Err(again) => shared = again,
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a digest it would be whatever the registry has at that moment.
    #[test]
    fn the_image_of_moat_is_pinned() {
        let image: Reference = BASE_IMAGE.parse().expect("a reference");
        assert!(
            matches!(&image, Reference::Registry { registry, digest: Some(_), .. } if registry == "ghcr.io"),
            "{image:?}"
        );
    }
}
