//! Puts the parts together, in the order in which they depend on each other.

mod pulse;
pub(crate) mod steps;
mod timezone;
mod vm;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, PipeReader};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use moatvm_dns::Resolver;
use moatvm_log::{Event, Log};
use moatvm_policy::{Mode, Policy};
use moatvm_proto::host::{Dial, Guest};
use moatvm_proto::{DEFAULT_PATH, Exec, Exit, PORT};
use moatvm_proxy::{Proxy, Questions};
use moatvm_rootfs::{Image, Reference, Store, StoreConfig};
use moatvm_vm::{Counters, Denial, Denials, HOST_ADDRESS};
use rustix::process::{Resource, getrlimit, setrlimit};
use tokio::net::unix::pipe;
use tokio::runtime::Runtime;

#[cfg(target_os = "macos")]
use self::pulse::Pulse;
use self::timezone::TimeZone;
use self::vm::{Kept, MEMORY_MIB, NewVm, Source, Vm};
use crate::agent::Agent;
use crate::agent::setup::{Install, Origin, Script, Step};
use crate::agent::sign_ins::{Keeper, SignIn};
use crate::attach::server::{About, Server};
use crate::output::{self, Fetched, Target, Unpacked, Wanted};
use crate::state::label::Label;
use crate::state::{self, SessionDir};
use crate::terminal::signals::Signals;
use crate::terminal::streams::Streams;
use crate::workspace::agreed;
use crate::workspace::{self, GUEST_DIR, Imported, Repository};
use crate::{Error, Result, terminal, user};

/// The log takes this much. After that the session lets nothing through any more.
const MAX_LOG: u64 = 1 << 30;
/// How long the guest may take to boot.
const BOOT: Duration = Duration::from_secs(30);
/// How often the user's terminal is told that the open questions have changed. The guest decides how often they do.
const QUESTIONS_PAUSE: Duration = Duration::from_millis(200);
/// How often the thread that logs denials looks whether the session has ended.
const DENIALS_PAUSE: Duration = Duration::from_millis(200);
/// How long a command that uses the VM right now can hold up its end. Requests to the guest take at most 10 s.
const LAST_USE: Duration = Duration::from_secs(15);
/// Every connection of the guest is two files here, and there can be some thousands.
const OPEN_FILES: u64 = 65_536;

/// Where Debian and Alpine keep the certificate authorities, and what we tell every tool to use.
const CA_FILE: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Where a system keeps certificate authorities of its own. When a package makes `update-ca-certificates` write
/// [`CA_FILE`] anew, ours is still in it.
const OWN_CA_FILE: &str = "/usr/local/share/ca-certificates/moat.crt";
/// Java has a list of its own, which no variable replaces without a message from every program. The places are those of
/// Debian's and Alpine's packages and of the usual images; more than one can be the same file. A Java that does not
/// take the certificate cannot connect, and that is no reason to stop the session. Arguments: the certificate, and the
/// root directory, which is empty in the guest.
///
/// A Java that a package brings during the session makes its list from the links in `/etc/ssl/certs`, so ours gets one,
/// as `update-ca-certificates` would make it.
const TRUST_IN_JAVA: &str = r#"
ln -sf "$1" "$2/etc/ssl/certs/moat.pem"
for store in "$JAVA_HOME"/lib/security/cacerts "$JAVA_HOME"/jre/lib/security/cacerts \
    "$2"/usr/lib/jvm/*/lib/security/cacerts "$2"/usr/lib/jvm/*/jre/lib/security/cacerts \
    "$2"/opt/*/lib/security/cacerts "$2"/opt/*/*/lib/security/cacerts; do
    [ -f "$store" ] || continue
    "${store%/lib/security/cacerts}/bin/keytool" -importcert -noprompt -alias moat -file "$1" -keystore "$store" \
        -storepass changeit </dev/null >/dev/null 2>&1 || :
done"#;
/// The variables with which tools are told so.
const CA_VARIABLES: [&str; 8] = [
    "CARGO_HTTP_CAINFO",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "NODE_EXTRA_CA_CERTS",
    "PIP_CERT",
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_FILE",
    "UV_SSL_CERT_FILE",
];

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
    /// Starts the VM, puts a clone of the repository into it and prepares the agent. `progress` is told what takes time.
    /// `server` lets others in as soon as the session has a name.
    pub fn start(machine: &Machine, spec: Spec, server: &Arc<Server>, progress: &dyn Fn(Progress<'_>)) -> Result<Self> {
        let Spec {
            label,
            image,
            agent,
            mut policy,
            repository,
            scripts,
            sign_in,
            outputs,
        } = spec;
        // Before anything that takes time.
        state::prepare(&machine.state)?;
        let source = Source::open(machine, progress)?;
        let part = |name: &str| machine.parts.join(name);
        raise_open_files();
        for script in &scripts {
            if let Origin::Project(path) = &script.origin {
                repository.check_script(path)?;
            }
        }

        let (dir, log) = SessionDir::create(&machine.state, label, |name| repository.has_result_of(name))?;
        let log = Arc::new(Log::new(log, MAX_LOG));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| Error::io("start the runtime", e))?;
        let signals = Signals::start(runtime.handle(), &[&dir.socket, &dir.work], Some(server.goodbye()))?;
        let about = About {
            name: dir.name.clone(),
            label: dir.label.clone(),
            agent: agent.name.clone(),
            repository: repository.root().to_owned(),
            base: repository.base().to_owned(),
            object_format: repository.object_format().to_owned(),
            exec: Exec::default(),
        };
        server.open(&dir.socket, dir.words()?, about)?;

        progress(Progress::Step(
            "preparing the image (the first time, this can take some minutes)",
        ));
        let config = StoreConfig::new(machine.state.join("images"), part("moat-init"), part("mke2fs"))
            .looking_for(&Install::programs(), DEFAULT_PATH);
        let store = Store::open(config)?;
        let image = store.get(&image)?;
        clean_up(&store, server, progress);

        // Before there is a VM: nothing in it has a say in what the policy allows.
        let mut setup = Vec::new();
        if let Some(install) = agent.install.clone() {
            if image.has(install.program) {
                if let Some(notice) = install.is_in_the_image()? {
                    server.say(&notice);
                }
            } else {
                let opens = install.open(|program| image.has(program), &mut policy, server.has_terminal())?;
                setup.push(Step::Install { install, opens });
            }
        }
        setup.extend(scripts.into_iter().map(Step::Script));

        let presets: Vec<_> = policy.presets.iter().map(|preset| preset.name()).collect();
        log.record(&Event::Session {
            name: &dir.name,
            label: dir.label.as_ref().map(Label::as_str),
            image: &image.digest.to_string(),
            base: repository.base(),
            mode: match policy.mode {
                Mode::Deny => "deny",
                Mode::Ask => "ask",
                Mode::Allow => "allow",
            },
            presets: &presets,
            rules: policy.rules.len(),
            agent: &agent.name,
            repository: &repository.root().to_string_lossy(),
        })
        .map_err(|e| Error::io("write the session log", e))?;

        let ask = || {
            progress(Progress::Note(
                "macOS asks on the screen of this Mac whether moat may use its key for the sign-in that is \
                 kept (\"Always Allow\" is good until the next update)",
            ));
            progress(Progress::Step("waiting for you"));
        };
        // Not if a script has started it: nobody would answer, and it would wait for ever.
        let ask = server.is_watched().then_some(&ask as &dyn Fn());
        // Before the VM: without the key it needs no disk, and what is there stays as it is.
        let sign_in = sign_in.and_then(|sign_in| match Keeper::new(&sign_in, &machine.state, ask) {
            Ok(keeper) => Some((sign_in, keeper)),
            Err(e) => {
                server.say(&format!("this session goes on without the sign-in that is kept: {e}"));
                None
            }
        });
        progress(Progress::Step("starting the VM"));
        let NewVm {
            vm,
            sockets,
            denials,
            usage,
            notice,
            kept,
        } = source.prepare(
            dir.number(),
            &image.open()?,
            sign_in.as_ref().map(|(sign_in, _)| sign_in.number()),
            &|files| signals.also_remove(files.to_owned()),
        )?;
        // The image can have taken minutes. Not before the VM has the disk: whoever forgets the sign-in from now on finds
        // the disk and removes it.
        let sign_in = sign_in.filter(|(sign_in, _)| sign_in.is_wanted(&repository, &machine.state));
        if sign_in.is_some() {
            server.say(if kept.is_some() {
                "the sign-in is kept for this repository. moat sign-ins forget removes it"
            } else {
                "another session has the sign-in that is kept for this repository. This one needs its own, and that is \
                 not kept"
            });
        }
        // Everything the guest can reach is there before the guest is.
        let policy = Arc::new(policy);
        // Somebody can only be asked where Moat has a menu.
        let questions = server
            .has_terminal()
            .then(|| Arc::new(Questions::new(Arc::clone(&log))));
        if let Some(questions) = &questions {
            let (repository, state) = (repository.clone(), machine.state.clone());
            let comment = format!("Allowed in session {}", dir.name);
            let remember = move |rule: &_| {
                let (before, after) = workspace::add_rule(repository.root(), rule, &comment)?;
                // If this fails, the rule is there all the same, and the next session asks about it.
                let _ = agreed::carry_over(&repository, &state, &before, &after);
                Ok(())
            };
            server.ask(Arc::clone(questions), Arc::new(remember));
            runtime.spawn(show_questions(Arc::clone(questions), Arc::clone(server)));
        }
        let proxy = Proxy::new(Arc::clone(&policy), Arc::clone(&log), agent.secrets, questions)?;
        let ca = proxy.ca_pem().to_owned();
        let resolver = Resolver::new(policy, Arc::clone(&log), HOST_ADDRESS);
        {
            let _entered = runtime.enter();
            let failed = |e| Error::io("serve the VM", e);
            let services = sockets.into_services().map_err(failed)?;
            runtime.spawn(proxy.serve(services.web));
            runtime.spawn(resolver.serve(services.dns_udp, services.dns_tcp));
        }
        let denials = DenialLog::start(denials, Arc::clone(&log));

        let vm = Arc::new(vm.boot()?);
        if let Some(usage) = usage {
            server.measure(usage, u64::from(MEMORY_MIB) << 20);
        }
        let guest = Arc::new(Guest::new(Dialer(Arc::clone(&vm))));
        #[cfg_attr(not(target_os = "macos"), allow(unused_mut, reason = "the pulse comes later"))]
        let mut session = Self {
            #[cfg(target_os = "macos")]
            pulse: None,
            exec: Exec {
                args: agent.command,
                env: environment(&image.config.env, agent.env),
                cwd: GUEST_DIR.to_owned(),
                user: image.config.user.clone(),
                tty: None,
            },
            setup,
            keeper: sign_in.filter(|_| kept.is_some()).map(|(_, keeper)| keeper),
            handed_over: false,
            outputs,
            state: machine.state.clone(),
            guest,
            vm,
            _kept: kept,
            denials,
            signals,
            runtime,
            log,
            dir,
            image,
            server: Door(Arc::clone(server)),
            repository,
            exit: None,
        };
        if let Some(notice) = notice {
            session.runtime.spawn(follow(notice, Arc::clone(server)));
        }
        let failed = |e| Error::Guest(format!("start the VM: {e}"));
        #[cfg_attr(not(target_os = "macos"), allow(unused_variables, reason = "for the pulse"))]
        let boot = session.guest.wait_ready(BOOT).map_err(failed)?;
        #[cfg(target_os = "macos")]
        {
            let (vm, server) = (Arc::clone(&session.vm), Arc::clone(server));
            let restarted = move || {
                server.say("the VM has restarted by itself, so the agent is gone. The session ends");
                let _ = vm.stop();
            };
            session.pulse = Some(Pulse::start(Arc::clone(&session.guest), boot, pulse::EVERY, restarted));
        }
        for file in [CA_FILE, OWN_CA_FILE] {
            session
                .guest
                .put_file(file, 0o644, "0:0", ca.as_bytes(), BOOT)
                .map_err(failed)?;
        }
        // An image that has a time zone of its own keeps it.
        if let Some(zone) = TimeZone::of_user().filter(|_| !session.exec.env.contains_key("TZ")) {
            let file = format!("{}/{}", timezone::DIRECTORY, zone.name);
            // In an image where this does not work, the agent has UTC.
            let put = session.guest.put_file(&file, 0o644, "0:0", &*zone.rules, BOOT);
            if put.is_ok() {
                session.exec.env.insert("TZ".to_owned(), zone.name);
            }
        }
        let root = Exec {
            env: session.exec.env.clone(),
            ..Exec::default()
        };
        workspace::prepare(&session.guest, &root, TRUST_IN_JAVA, &[OWN_CA_FILE, ""])?;
        for (path, content) in &agent.files {
            session
                .guest
                .put_file(path, 0o644, "0:0", content.as_bytes(), BOOT)
                .map_err(failed)?;
        }
        for (path, content) in &agent.defaults {
            workspace::write_default(&session.guest, &Exec::default(), path, content)?;
        }
        workspace::make_dir(&session.guest, &session.exec)?;
        session
            .repository
            .send(&*session.guest, &session.exec, &session.branch())?;
        if let Some((script, args)) = &agent.settings {
            let args: Vec<_> = args.iter().map(String::as_str).collect();
            workspace::prepare(&session.guest, &session.exec, script, &args)?;
        }
        let vm = Arc::clone(&session.vm);
        server.connect(&session.exec, Arc::new(move || vm.connect(PORT)));
        Ok(session)
    }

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

/// Removes images that nobody needs any more. The session can go on without that.
fn clean_up(store: &Store, server: &Server, progress: &dyn Fn(Progress<'_>)) {
    let failed = match store.images().remove_old() {
        Ok(result) => {
            match result.removed.len() {
                0 => {}
                1 => progress(Progress::Note("removed an image that was not used for a long time")),
                more => progress(Progress::Note(&format!(
                    "removed {more} images that were not used for a long time"
                ))),
            }
            result.failed
        }
        Err(e) => vec![e],
    };
    for error in failed {
        server.say(&format!("an old image is still there: {error}"));
    }
}

/// Ends the session when `moat-vmd` has to end, as long as the agent's work can still be fetched.
async fn follow(notice: PipeReader, server: Arc<Server>) {
    if let Ok(notice) = pipe::Receiver::from_owned_fd(notice.into())
        && notice.readable().await.is_ok()
    {
        server.stop("the service moat-vmd ends, and the VM with it, so the session ends too");
    }
}

/// Tells the user's terminal when the open questions change.
pub(crate) async fn show_questions(questions: Arc<Questions>, server: Arc<Server>) {
    let mut changes = questions.changes();
    while changes.changed().await.is_ok() {
        server.show_questions();
        tokio::time::sleep(QUESTIONS_PAUSE).await;
    }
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

/// Writes what the firewall stops into the session log.
struct DenialLog {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DenialLog {
    fn start(mut denials: Denials, log: Arc<Log>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            follow_denials(
                || denials.next(DENIALS_PAUSE),
                || stopped.load(Ordering::Relaxed),
                |denial| {
                    let _ = log.record(&denial.event());
                },
            );
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    fn stop(mut self) {
        self.end();
    }

    fn end(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for DenialLog {
    fn drop(&mut self) {
        self.end();
    }
}

/// Passes on what the firewall stops, until nothing has come for a whole wait after the end. The kernel holds packets back
/// for up to 0.1 seconds, so a wait that began before the end can be over before the last ones are there.
fn follow_denials(
    mut next: impl FnMut() -> io::Result<Vec<Denial>>,
    has_ended: impl Fn() -> bool,
    mut record: impl FnMut(&Denial),
) {
    loop {
        let is_last = has_ended();
        // After an error the counters still have everything. The packets are stopped in any case.
        let Ok(denials) = next() else { return };
        denials.iter().for_each(&mut record);
        if denials.is_empty() && is_last {
            return;
        }
    }
}

/// The agent's environment: the image's, then ours, then the agent's own.
fn environment(image: &[String], agent: BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env: BTreeMap<_, _> = image
        .iter()
        .filter_map(|entry| entry.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    let mut set = |name: &str, value: &str| env.insert(name.to_owned(), value.to_owned());
    for name in CA_VARIABLES {
        set(name, CA_FILE);
    }
    // Connections end at the proxy without this as well. But a tool that knows about it gets told why a host is denied,
    // instead of an unknown name.
    let proxy = format!("http://{HOST_ADDRESS}:3128");
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        set(name, &proxy);
    }
    for name in ["NO_PROXY", "no_proxy"] {
        set(name, "localhost,127.0.0.1,::1");
    }
    env.extend(agent);
    env
}

/// The limit for open files is low for a process that starts from a shell. The user can raise it, up to a point.
fn raise_open_files() {
    let mut limit = getrlimit(Resource::Nofile);
    let wanted = limit.maximum.map_or(OPEN_FILES, |maximum| maximum.min(OPEN_FILES));
    if limit.current.is_some_and(|current| current < wanted) {
        limit.current = Some(wanted);
        let _ = setrlimit(Resource::Nofile, limit);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// An agent could otherwise try something right before its end, and only the number of packets would say so.
    #[test]
    fn what_is_stopped_right_before_the_end_is_in_the_log() {
        let denial = Denial {
            reason: moatvm_log::PacketReason::Denied,
            protocol: 6,
            source: HOST_ADDRESS,
            destination: HOST_ADDRESS,
            port: Some(22),
        };
        let ended = std::cell::Cell::new(false);
        // The session ends during the first wait, and the kernel brings the packet only after it.
        let mut waits = [vec![], vec![denial], vec![]].into_iter();
        let next = || {
            ended.set(true);
            Ok(waits.next().expect("it goes on after the end"))
        };
        let mut recorded = Vec::new();
        follow_denials(next, || ended.get(), |denial| recorded.push(*denial));
        assert_eq!(recorded, [denial]);
    }

    /// Without a digest it would be whatever the registry has at that moment.
    #[test]
    fn the_image_of_moat_is_pinned() {
        let image: Reference = BASE_IMAGE.parse().expect("a reference");
        assert!(
            matches!(&image, Reference::Registry { registry, digest: Some(_), .. } if registry == "ghcr.io"),
            "{image:?}"
        );
    }

    #[test]
    fn the_environment_of_the_agent() {
        let image = ["PATH=/opt/bin", "LANG=C.UTF-8", "SSL_CERT_FILE=/other", "broken"].map(str::to_owned);
        let agent = [("LANG".to_owned(), "de".to_owned())].into();
        let env = environment(&image, agent);
        for (name, value) in [
            ("PATH", "/opt/bin"),
            ("LANG", "de"),
            ("SSL_CERT_FILE", CA_FILE),
            ("https_proxy", "http://198.18.0.1:3128"),
        ] {
            assert_eq!(env[name], value);
        }
        assert!(!env.contains_key("broken"));
    }

    /// Every connection of the guest takes two, and macOS starts programs with 256.
    #[test]
    fn many_files_can_be_open() {
        raise_open_files();
        let limit = getrlimit(Resource::Nofile);
        let wanted = limit.maximum.map_or(OPEN_FILES, |maximum| maximum.min(OPEN_FILES));
        assert!(limit.current.is_none_or(|current| current >= wanted), "{limit:?}");
    }

    /// Every Java gets the certificate, and one that refuses it does not keep the others from it.
    #[test]
    fn java_is_told_about_the_certificate() {
        let dir = std::env::temp_dir().join(format!("moat-java-{}", std::process::id()));
        fs::create_dir_all(dir.join("etc/ssl/certs")).expect("create");
        let homes = ["home", "usr/lib/jvm/8/jre", "usr/lib/jvm/21", "opt/java/openjdk"].map(|home| dir.join(home));
        for home in &homes {
            fs::create_dir_all(home.join("lib/security")).expect("create");
            fs::create_dir_all(home.join("bin")).expect("create");
            fs::write(home.join("lib/security/cacerts"), "").expect("write");
            let keytool = home.join("bin/keytool");
            fs::write(&keytool, "#!/bin/sh\necho \"$@\" >\"$0.args\"; exit 1\n").expect("write");
            fs::set_permissions(&keytool, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let status = std::process::Command::new("sh")
            .args(["-c", TRUST_IN_JAVA, "moat", "/the/certificate"])
            .arg(&dir)
            .env("JAVA_HOME", &homes[0])
            .status()
            .expect("sh");
        assert!(status.success());
        let link = fs::read_link(dir.join("etc/ssl/certs/moat.pem")).expect("a link");
        assert_eq!(link, Path::new("/the/certificate"));
        for home in &homes {
            let args = fs::read_to_string(home.join("bin/keytool.args")).expect("keytool was called");
            let store = home.join("lib/security/cacerts");
            let want = format!("-file /the/certificate -keystore {}", store.display());
            assert!(args.contains(&want), "{args}");
        }
        fs::remove_dir_all(&dir).expect("remove");
    }
}
