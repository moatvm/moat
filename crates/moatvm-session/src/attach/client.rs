//! What the user can do with a session that runs in another process.

use std::fs::File;
use std::io;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::channel;
use std::thread;
use std::time::Duration;

use moatvm_proto::frame::{self, Kind};
use moatvm_proto::host::{Dial, Guest};
use moatvm_proto::{Exec, Exit, WinSize};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::agent::SHELL;
pub use crate::attach::find::{Found, find, sessions};
use crate::attach::remote::Remote;
use crate::attach::view::{self, Shown, Viewed};
use crate::attach::wire::{self, Event, Info, Op, Open, Start, State, VERSION};
use crate::output::{self, Target, Unpacked, Wanted};
use crate::state::label::{Label, Names};
use crate::terminal::keys::Key;
use crate::terminal::screen::clamp;
use crate::terminal::signals::Signals;
use crate::terminal::streams::Streams;
use crate::terminal::tell::Teller;
use crate::user::{self, User};
use crate::workspace::{GUEST_DIR, Imported, Repository};
use crate::{Error, Result, files, state, terminal};

/// How long a session may take to answer. To connect with its VM it may need a while.
const ANSWER: Duration = Duration::from_secs(15);

/// How long an interrupted pull may still take to clean up in the VM.
const GOODBYE: Duration = Duration::from_secs(2);

/// Makes the directory `$1` of the user's for the result of [`Running::pull`]. Old ones are from pulls that were killed.
const MAKE_DIR: &str = r#"umask 077; dir=$(dirname "$1"); mkdir -p "$dir" || exit
find "$dir" -maxdepth 1 -name 'pull.*' -mmin +1440 -exec rm -rf {} + || :
rm -rf "$1" && exec mkdir "$1""#;

/// Starts a session process with `command`, tells it what to do and shows it until the session is over or the user
/// leaves. The process takes all this with [`crate::Server::background`].
pub fn start<T: Serialize + DeserializeOwned>(command: Command, key: Key, request: T) -> Result<Viewed> {
    launch(command, Shown::Yes(key), request).map(|(viewed, _)| viewed)
}

/// The same, but only until the agent runs, or the setup before it. Then it returns the name of the session, which goes
/// on. There is none if the session has failed before that, or if the user has given up.
pub fn start_detached<T: Serialize + DeserializeOwned>(
    command: Command,
    request: T,
) -> Result<(Viewed, Option<String>)> {
    launch(command, Shown::Detached, request)
}

fn launch<T: Serialize + DeserializeOwned>(
    mut command: Command,
    shown: Shown,
    request: T,
) -> Result<(Viewed, Option<String>)> {
    let failed = |e| Error::io("start the session process", e);
    let (ours, theirs) = UnixStream::pair().map_err(failed)?;
    // What it cannot tell over the connection still goes to the terminal.
    command.stdin(OwnedFd::from(theirs)).stdout(Stdio::null());
    let mut child = command.spawn().map_err(failed)?;
    // It still has the other end of the connection.
    drop(command);
    let (size, terminal) = terminal::for_agent();
    let start = Start {
        size,
        terminal,
        detached: shown == Shown::Detached,
        watched: terminal::interactive(),
        request,
    };
    frame::send(&ours, &start).map_err(|e| failed(io::Error::other(e.to_string())))?;
    let (viewed, name) = view::view(ours, shown, Teller::starting())?;
    if matches!(viewed, Viewed::Ended(_)) {
        let _ = child.wait();
    }
    Ok((viewed, name))
}

/// A session that is running.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Running {
    pub name: String,
    /// What the user calls it.
    pub label: Option<Label>,
    pub(super) socket: PathBuf,
}

/// Connects with the VM of a session, through the session process.
impl Dial for Running {
    fn dial(&self, _: u32) -> io::Result<UnixStream> {
        let failed = |e: Error| io::Error::other(e.to_string());
        let stream = self.open(Op::Dial).map_err(failed)?;
        match self.answer(&stream).map_err(failed)? {
            Event::Dialed => wire::receive_stream(&stream),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

impl Running {
    /// A session process that was killed leaves its socket behind.
    pub(super) fn is_alive(&self) -> bool {
        !matches!(
            self.connect().map_err(|e| e.kind()),
            Err(io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound)
        )
    }

    fn connect(&self) -> io::Result<UnixStream> {
        state::with_address(&self.socket, |path| UnixStream::connect(path))
    }

    fn error(&self, what: impl std::fmt::Display) -> Error {
        Error::Session(format!("session {}: {what}", self.names()))
    }

    pub fn names(&self) -> Names<'_> {
        Names::new(&self.name, self.label.as_ref())
    }

    pub(crate) fn open(&self, op: Op) -> Result<UnixStream> {
        let stream = self.connect().map_err(|e| self.error(e))?;
        stream.set_read_timeout(Some(ANSWER)).map_err(|e| self.error(e))?;
        frame::send(&stream, &Open { version: VERSION, op }).map_err(|e| self.error(e))?;
        Ok(stream)
    }

    fn answer(&self, stream: &UnixStream) -> Result<Event> {
        match frame::receive(stream).map_err(|e| self.error(e))? {
            Event::Error { message } => Err(self.error(message)),
            event => Ok(event),
        }
    }

    pub fn info(&self) -> Result<Info> {
        match self.answer(&self.open(Op::Info)?)? {
            Event::Info(info) => Ok(*info),
            _ => Err(self.error("it does not say how it is")),
        }
    }

    /// The same once the VM can be used.
    fn started(&self) -> Result<Info> {
        let info = self.info()?;
        match info.state {
            State::Starting => Err(self.error("it is still starting")),
            State::Ending => Err(self.error("it is just ending")),
            _ => Ok(info),
        }
    }

    /// Shows the agent on the terminal of this process.
    pub fn attach(&self, key: Key) -> Result<Viewed> {
        if !terminal::interactive() {
            return Err(Error::Invalid("moat attach needs a terminal".to_owned()));
        }
        self.view(Op::Attach { size: terminal::size() }, key)
    }

    /// Ends the agent, and shows how its work comes back.
    pub fn stop(&self) -> Result<Viewed> {
        self.view(Op::Stop, Key::default())
    }

    /// Shows the agent on something that is not a terminal of this process. If it is shown somewhere else already, it
    /// leaves that with `take`, and without it this is `None`.
    pub fn show(&self, size: WinSize, take: bool) -> Result<Option<Remote>> {
        if !take && self.info()?.state == State::Attached {
            return Ok(None);
        }
        let size = clamp(size);
        let stream = self.open(Op::Attach { size })?;
        let first = frame::read(&stream)
            .and_then(|frame| frame.ok_or(moatvm_proto::Error::Closed))
            .map_err(|e| self.error(e))?;
        if first.kind == Kind::Request
            && let Event::Error { message } = frame::decode(&first).map_err(|e| self.error(e))?
        {
            return Err(self.error(message));
        }
        stream.set_read_timeout(None).map_err(|e| self.error(e))?;
        Remote::start(stream, size, first).map(Some).map_err(|e| self.error(e))
    }

    /// Ends the agent as [`Running::stop`] does, and does not wait for what comes after that.
    pub fn stop_soon(&self) -> Result<()> {
        let stream = self.open(Op::Stop)?;
        // Not just closed: macOS refuses the session almost everything on a connection whose other side is gone, so it
        // would never get to the request. Now it knows that nothing more comes, and closes the connection after it has
        // told the agent. If this fails, it has done that already.
        let _ = stream.shutdown(Shutdown::Write);
        while let Some(frame) = frame::read(&stream).map_err(|e| self.error(e))? {
            if frame.kind == Kind::Request
                && let Event::Error { message } = frame::decode(&frame).map_err(|e| self.error(e))?
            {
                return Err(self.error(message));
            }
        }
        Ok(())
    }

    fn view(&self, op: Op, key: Key) -> Result<Viewed> {
        let stream = self.open(op)?;
        // From now on the session speaks when it has something to say.
        stream.set_read_timeout(None).map_err(|e| self.error(e))?;
        view::view(stream, Shown::Yes(key), Teller::later()).map(|(viewed, _)| viewed)
    }

    /// Runs a program in the VM as the agent runs there, on the terminal and the streams of this process. Without one
    /// that is a shell.
    pub fn exec(&self, args: Vec<String>) -> Result<Exit> {
        let mut exec = self.started()?.exec;
        exec.args = args;
        if exec.args.is_empty() {
            exec.args = SHELL.map(str::to_owned).to_vec();
        }
        if terminal::interactive() {
            exec.tty = Some(terminal::size());
            exec.env.extend(terminal::environment());
        }
        let runtime = runtime()?;
        let signals = Signals::start(runtime.handle(), &[], None)?;
        terminal::streams::attach(&Arc::new(Guest::new(self.clone())), &exec, &signals, Streams::Ours)
    }

    /// Takes the commits the agent has made so far over into the user's repository, while it goes on. All of that happens
    /// in this process, as the user. Returns `None` if there are none, and what is not in them in words for the user.
    pub fn pull(&self, user: &User) -> Result<(Option<Imported>, Vec<String>)> {
        let info = self.started()?;
        let repository = Repository::of(
            info.repository.clone(),
            info.base.clone(),
            info.object_format.clone(),
            user.clone(),
        );
        let dir = pull_dir(user);
        // A signal ends this at once, but the result can be large, here and in the VM.
        let runtime = runtime()?;
        let goodbye = {
            let (guest, exec, repository) = (Guest::new(self.clone()), info.exec.clone(), repository.clone());
            let (guest, repository) = (Arc::new(guest), Arc::new(repository));
            Box::new(move |_| {
                let (guest, exec, repository) = (Arc::clone(&guest), exec.clone(), Arc::clone(&repository));
                let (done, wait) = channel();
                thread::spawn(move || {
                    repository.abandon_so_far(&guest, &exec);
                    let _ = done.send(());
                });
                // The VM may not answer, and the user wants to end this now.
                let _ = wait.recv_timeout(GOODBYE);
            })
        };
        let signals = Signals::start(runtime.handle(), &[&dir], Some(goodbye))?;
        user::output(user.command("sh").args(["-c", MAKE_DIR, "moat"]).arg(&dir), ANSWER)
            .map_err(|e| Error::Workspace(format!("make a directory for the result: {e}")))?;
        let result = pull(
            &Guest::new(self.clone()),
            &info.exec,
            &repository,
            &dir,
            &info.names().branch(),
        );
        files::remove(&dir);
        drop(signals);
        result
    }

    /// Takes files out of the workspace while the agent goes on. As with [`Running::pull`], this process does all of it.
    pub fn get(&self, user: &User, state: &Path, wanted: &Wanted) -> Result<Unpacked> {
        let info = self.started()?;
        let dir = pull_dir(user);
        let runtime = runtime()?;
        // The connection ends with this process, and with it what packs the files.
        let signals = Signals::start(runtime.handle(), &[&dir], None)?;
        user::output(user.command("sh").args(["-c", MAKE_DIR, "moat"]).arg(&dir), ANSWER)
            .map_err(|e| Error::Workspace(format!("make a directory for the files: {e}")))?;
        let get = || {
            let guest = Guest::new(self.clone());
            let fetched = output::fetch(&guest, &info.exec, GUEST_DIR, wanted, &dir.join("output.tar"))?;
            state::prepare(state)?;
            let target = Target::for_now(state, &self.name, wanted)?;
            signals.also_remove(target.unfinished().to_owned());
            output::unpack(&fetched, wanted, target)
        };
        let result = get();
        files::remove(&dir);
        result
    }
}

/// Each process has its own.
fn pull_dir(user: &User) -> PathBuf {
    user.home().join(format!(".cache/moat/pull.{}", std::process::id()))
}

/// For [`Signals`].
fn runtime() -> Result<tokio::runtime::Runtime> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    let runtime = builder.worker_threads(1).enable_all().build();
    runtime.map_err(|e| Error::io("start the runtime", e))
}

fn pull<D: Dial>(
    guest: &Guest<D>,
    exec: &Exec,
    repository: &Repository,
    dir: &Path,
    branch: &str,
) -> Result<(Option<Imported>, Vec<String>)> {
    let bundle = dir.join("result.bundle");
    let failed = |e| Error::io("prepare for the result", e);
    let mut file = File::create_new(&bundle).map_err(failed)?;
    let collected = repository.collect_so_far(guest, exec, &mut file)?;
    drop(file);
    let imported = if collected.any {
        repository.import(&bundle, dir, branch)?
    } else {
        None
    };
    Ok((imported, collected.left_behind))
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn what_a_killed_pull_left_is_removed_later() {
        let home = std::env::temp_dir().join(format!("moat-pull-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let user = User::current().expect("user").with_home(&home);
        fs::create_dir(&home).expect("mkdir");
        let script = "cd ~ && mkdir -p .cache/moat/pull.old .cache/moat/pull.new && touch .cache/moat/pull.old/x && \
                      touch -t 202001010000 .cache/moat/pull.old";
        user::output(user.command("sh").args(["-c", script]), ANSWER).expect("prepare");
        let dir = pull_dir(&user);
        user::output(user.command("sh").args(["-c", MAKE_DIR, "moat"]).arg(&dir), ANSWER).expect("make");
        assert!(dir.is_dir());
        let old = home.join(".cache/moat/pull.old");
        assert!(!old.exists() && home.join(".cache/moat/pull.new").exists());
        fs::remove_dir_all(&home).expect("clean up");
    }
}
