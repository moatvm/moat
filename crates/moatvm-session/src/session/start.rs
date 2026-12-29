//! The start of a session, one step after the other. The order is part of the design: what the policy allows is decided
//! before there is a VM, and what the guest can reach is there before the guest is.
//!
//! If a step fails, what the steps before it have made is dropped in the opposite order.

use std::io::PipeReader;
use std::sync::Arc;
use std::time::Duration;

use moatvm_dns::Resolver;
use moatvm_log::{Event, Log};
use moatvm_policy::{Mode, Policy};
use moatvm_proto::host::Guest;
use moatvm_proto::{DEFAULT_PATH, Exec, PORT};
use moatvm_proxy::{Proxy, Questions, Secret};
use moatvm_rootfs::{Image, Reference, Store, StoreConfig};
use moatvm_vm::{HOST_ADDRESS, Sockets};
use rustix::process::{Resource, getrlimit, setrlimit};
use tokio::net::unix::pipe;
use tokio::runtime::Runtime;

use super::denials::DenialLog;
use super::environment::{CA_FILE, OWN_CA_FILE, TRUST_IN_JAVA, environment};
#[cfg(target_os = "macos")]
use super::pulse::{self, Pulse};
use super::timezone::{self, TimeZone};
use super::vm::{MEMORY_MIB, NewVm, Source};
use super::{Dialer, Door, Machine, Progress, Session, Spec};
use crate::agent::Agent;
use crate::agent::setup::{Install, Origin, Step};
use crate::agent::sign_ins::{Keeper, SignIn};
use crate::attach::server::{About, Server};
use crate::state::label::Label;
use crate::state::{self, SessionDir};
use crate::terminal::signals::Signals;
use crate::workspace::{self, GUEST_DIR, Repository, agreed};
use crate::{Error, Result};

/// The log takes this much. After that the session lets nothing through any more.
const MAX_LOG: u64 = 1 << 30;
/// How long the guest may take to boot.
const BOOT: Duration = Duration::from_secs(30);
/// How often the user's terminal is told that the open questions have changed. The guest decides how often they do.
const QUESTIONS_PAUSE: Duration = Duration::from_millis(200);
/// Every connection of the guest is two files here, and there can be some thousands.
const OPEN_FILES: u64 = 65_536;

impl Session {
    /// Starts the VM, puts a clone of the repository into it and prepares the agent. `progress` is told what takes time.
    /// `server` lets others in as soon as the session has a name.
    pub fn start(machine: &Machine, spec: Spec, server: &Arc<Server>, progress: &dyn Fn(Progress<'_>)) -> Result<Self> {
        let Spec {
            label,
            image,
            mut agent,
            mut policy,
            repository,
            scripts,
            sign_in,
            outputs,
        } = spec;
        // Before anything that takes time.
        state::prepare(&machine.state)?;
        let source = Source::open(machine, progress)?;
        raise_open_files();
        for script in &scripts {
            if let Origin::Project(path) = &script.origin {
                repository.check_script(path)?;
            }
        }
        let steps = Steps {
            machine,
            server,
            progress,
        };
        let base = steps.open(label, &agent.name, &repository)?;

        let image = steps.get_image(&image)?;
        // Before there is a VM: nothing in it has a say in what the policy allows.
        let mut setup = steps.install(agent.install.take(), &image, &mut policy)?;
        setup.extend(scripts.into_iter().map(Step::Script));
        record_start(&base, &image, &policy, &agent, &repository)?;

        let (new, keeper) = steps.make_vm(&source, &base, &image, sign_in, &repository)?;
        let NewVm {
            vm,
            sockets,
            denials,
            usage,
            notice,
            kept,
        } = new;
        // Everything the guest can reach is there before the guest is.
        let secrets = std::mem::take(&mut agent.secrets);
        let ca = steps.serve(sockets, policy, secrets, &repository, &base)?;
        let denials = DenialLog::start(denials, Arc::clone(&base.log));

        let vm = Arc::new(vm.boot()?);
        if let Some(usage) = usage {
            server.measure(usage, u64::from(MEMORY_MIB) << 20);
        }
        let guest = Arc::new(Guest::new(Dialer(Arc::clone(&vm))));
        let Base {
            signals,
            runtime,
            log,
            dir,
        } = base;
        let mut session = Self {
            #[cfg(target_os = "macos")]
            pulse: None,
            exec: Exec {
                args: std::mem::take(&mut agent.command),
                env: environment(&image.config.env, std::mem::take(&mut agent.env)),
                cwd: GUEST_DIR.to_owned(),
                user: image.config.user.clone(),
                tty: None,
            },
            setup,
            keeper: keeper.filter(|_| kept.is_some()),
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
        session.wait_for_boot(server)?;
        session.furnish(&agent, &ca)?;
        let vm = Arc::clone(&session.vm);
        server.connect(&session.exec, Arc::new(move || vm.connect(PORT)));
        Ok(session)
    }

    /// Waits until the guest answers, and from then on notices when it starts again.
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables, reason = "for the pulse"))]
    fn wait_for_boot(&mut self, server: &Arc<Server>) -> Result<()> {
        let failed = |e| Error::Guest(format!("start the VM: {e}"));
        let boot = self.guest.wait_ready(BOOT).map_err(failed)?;
        #[cfg(target_os = "macos")]
        {
            let (vm, server) = (Arc::clone(&self.vm), Arc::clone(server));
            let restarted = move || {
                server.say("the VM has restarted by itself, so the agent is gone. The session ends");
                let _ = vm.stop();
            };
            self.pulse = Some(Pulse::start(Arc::clone(&self.guest), boot, pulse::EVERY, restarted));
        }
        Ok(())
    }

    /// Puts into the guest what the agent finds there: the certificate `ca`, the time zone, its files, the workspace and
    /// its first settings.
    fn furnish(&mut self, agent: &Agent, ca: &str) -> Result<()> {
        let failed = |e| Error::Guest(format!("start the VM: {e}"));
        for file in [CA_FILE, OWN_CA_FILE] {
            self.guest
                .put_file(file, 0o644, "0:0", ca.as_bytes(), BOOT)
                .map_err(failed)?;
        }
        // An image that has a time zone of its own keeps it.
        if let Some(zone) = TimeZone::of_user().filter(|_| !self.exec.env.contains_key("TZ")) {
            let file = format!("{}/{}", timezone::DIRECTORY, zone.name);
            // In an image where this does not work, the agent has UTC.
            let put = self.guest.put_file(&file, 0o644, "0:0", &*zone.rules, BOOT);
            if put.is_ok() {
                self.exec.env.insert("TZ".to_owned(), zone.name);
            }
        }
        let root = Exec {
            env: self.exec.env.clone(),
            ..Exec::default()
        };
        workspace::prepare(&self.guest, &root, TRUST_IN_JAVA, &[OWN_CA_FILE, ""])?;
        for (path, content) in &agent.files {
            self.guest
                .put_file(path, 0o644, "0:0", content.as_bytes(), BOOT)
                .map_err(failed)?;
        }
        for (path, content) in &agent.defaults {
            workspace::write_default(&self.guest, &Exec::default(), path, content)?;
        }
        workspace::make_dir(&self.guest, &self.exec)?;
        self.repository.send(&*self.guest, &self.exec, &self.branch())?;
        if let Some((script, args)) = &agent.settings {
            let args: Vec<_> = args.iter().map(String::as_str).collect();
            workspace::prepare(&self.guest, &self.exec, script, &args)?;
        }
        Ok(())
    }
}

/// What a session has before it has a VM. The fields are dropped from top to bottom, as in [`Session`].
struct Base {
    signals: Signals,
    runtime: Runtime,
    log: Arc<Log>,
    dir: SessionDir,
}

/// The steps before the VM boots, and what all of them need.
struct Steps<'a> {
    machine: &'a Machine,
    server: &'a Arc<Server>,
    progress: &'a dyn Fn(Progress<'_>),
}

impl Steps<'_> {
    /// Makes what a session has before anything of it runs: its directory and log, and what answers signals and other
    /// commands.
    fn open(&self, label: Option<Label>, agent: &str, repository: &Repository) -> Result<Base> {
        let server = self.server;
        let (dir, log) = SessionDir::create(&self.machine.state, label, |name| repository.has_result_of(name))?;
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
            agent: agent.to_owned(),
            repository: repository.root().to_owned(),
            base: repository.base().to_owned(),
            object_format: repository.object_format().to_owned(),
            exec: Exec::default(),
        };
        server.open(&dir.socket, dir.words()?, about)?;
        Ok(Base {
            signals,
            runtime,
            log,
            dir,
        })
    }

    /// Gets the image and converts it, if that has not happened yet.
    fn get_image(&self, reference: &Reference) -> Result<Image> {
        let Self {
            machine,
            server,
            progress,
        } = *self;
        let part = |name: &str| machine.parts.join(name);
        progress(Progress::Step(
            "preparing the image (the first time, this can take some minutes)",
        ));
        let config = StoreConfig::new(machine.state.join("images"), part("moat-init"), part("mke2fs"))
            .looking_for(&Install::programs(), DEFAULT_PATH);
        let store = Store::open(config)?;
        let image = store.get(reference)?;
        clean_up(&store, server, progress);
        Ok(image)
    }

    /// Whether the agent has to be installed. If so, the policy allows what that needs.
    fn install(&self, install: Option<Install>, image: &Image, policy: &mut Policy) -> Result<Vec<Step>> {
        let server = self.server;
        let mut setup = Vec::new();
        if let Some(install) = install {
            if image.has(install.program) {
                if let Some(notice) = install.is_in_the_image()? {
                    server.say(&notice);
                }
            } else {
                let opens = install.open(|program| image.has(program), policy, server.has_terminal())?;
                setup.push(Step::Install { install, opens });
            }
        }
        Ok(setup)
    }

    /// Makes the VM without starting it, with the disk for the sign-in if one is kept and no other session has it.
    fn make_vm(
        &self,
        source: &Source,
        base: &Base,
        image: &Image,
        sign_in: Option<SignIn>,
        repository: &Repository,
    ) -> Result<(NewVm, Option<Keeper>)> {
        let Self {
            machine,
            server,
            progress,
        } = *self;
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
        let vm = source.prepare(
            base.dir.number(),
            &image.open()?,
            sign_in.as_ref().map(|(sign_in, _)| sign_in.number()),
            &|files| base.signals.also_remove(files.to_owned()),
        )?;
        // The image can have taken minutes. Not before the VM has the disk: whoever forgets the sign-in from now on finds
        // the disk and removes it.
        let sign_in = sign_in.filter(|(sign_in, _)| sign_in.is_wanted(repository, &machine.state));
        if sign_in.is_some() {
            server.say(if vm.kept.is_some() {
                "the sign-in is kept for this repository. moat sign-ins forget removes it"
            } else {
                "another session has the sign-in that is kept for this repository. This one needs its own, and that is \
                 not kept"
            });
        }
        Ok((vm, sign_in.map(|(_, keeper)| keeper)))
    }

    /// Starts the proxy and the resolver, which are all that the guest can reach. Returns the certificate of the proxy.
    fn serve(
        &self,
        sockets: Sockets,
        policy: Policy,
        secrets: Vec<Secret>,
        repository: &Repository,
        base: &Base,
    ) -> Result<String> {
        let server = self.server;
        let Base { runtime, log, dir, .. } = base;
        let policy = Arc::new(policy);
        // Somebody can only be asked where Moat has a menu.
        let questions = server.has_terminal().then(|| Arc::new(Questions::new(Arc::clone(log))));
        if let Some(questions) = &questions {
            let (repository, state) = (repository.clone(), self.machine.state.clone());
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
        let proxy = Proxy::new(Arc::clone(&policy), Arc::clone(log), secrets, questions)?;
        let ca = proxy.ca_pem().to_owned();
        let resolver = Resolver::new(policy, Arc::clone(log), HOST_ADDRESS);
        {
            let _entered = runtime.enter();
            let failed = |e| Error::io("serve the VM", e);
            let services = sockets.into_services().map_err(failed)?;
            runtime.spawn(proxy.serve(services.web));
            runtime.spawn(resolver.serve(services.dns_udp, services.dns_tcp));
        }
        Ok(ca)
    }
}

/// Writes down what the session starts with.
fn record_start(base: &Base, image: &Image, policy: &Policy, agent: &Agent, repository: &Repository) -> Result<()> {
    let Base { log, dir, .. } = base;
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
    .map_err(|e| Error::io("write the session log", e))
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
    use super::*;

    /// Every connection of the guest takes two, and macOS starts programs with 256.
    #[test]
    fn many_files_can_be_open() {
        raise_open_files();
        let limit = getrlimit(Resource::Nofile);
        let wanted = limit.maximum.map_or(OPEN_FILES, |maximum| maximum.min(OPEN_FILES));
        assert!(limit.current.is_none_or(|current| current >= wanted), "{limit:?}");
    }
}
