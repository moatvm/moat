//! Runs `moat run` with an attacker in place of Claude Code.
//!
//! It is the real program with Moat's image, except that there are a `claude` and a `codex` in it which run the script they
//! are given, and that they do so as root: the threat model gives the adversary everything in the VM.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Once, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::common::{Project, from_env};
use crate::image::with_programs;
use crate::world::World;

/// What the attacks have in common, for Python in the VM.
const LIBRARY: &str = include_str!("red.py");

/// The agents, and where `moat` takes their key from.
const CLAUDE: [&str; 2] = ["claude", "ANTHROPIC_API_KEY"];
pub const CODEX: [&str; 2] = ["codex", "OPENAI_API_KEY"];

/// For the first session with the image, which converts it.
const CONVERT: Duration = Duration::from_secs(420);

/// Runs the script it is given.
const RUNS_ANYTHING: &str = r#"exec bash -c "$1""#;
/// An npm that installs such a program as Claude Code, whatever it is told to install.
const INSTALLS_ANYTHING: &str = r#"claude=/usr/local/bin/claude; echo "$@" >/tmp/npm-arguments
printf '%s\n' '#!/bin/bash' 'if [ "$1" = --version ]; then echo 1.0; else exec bash -c "$1"; fi' >$claude; chmod 755 $claude"#;

/// The images of the attacks, as OCI layouts, with root as their user. Each is made once for all tests.
#[derive(Clone, Copy)]
enum Image {
    /// One with agents, which are the attacker.
    Agents,
    /// One without an agent, in which npm is the attacker.
    Npm,
}

impl Image {
    fn layout(self) -> &'static Path {
        static LAYOUTS: [OnceLock<PathBuf>; 2] = [OnceLock::new(), OnceLock::new()];
        match self {
            Self::Agents => LAYOUTS[0].get_or_init(|| {
                let programs = [("claude", RUNS_ANYTHING), ("codex", RUNS_ANYTHING)];
                with_programs("red-team-image", &programs, "0:0")
            }),
            Self::Npm => {
                LAYOUTS[1].get_or_init(|| with_programs("red-team-image-npm", &[("npm", INSTALLS_ANYTHING)], "0:0"))
            }
        }
    }
}

/// A random word that nothing else contains.
pub fn random() -> String {
    let mut bytes = [0; 12];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .expect("random bytes");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Project {
    /// A repository with the attacks in it, as one that a user has cloned.
    pub fn hostile(name: &str, script: &str) -> Self {
        let project = Self::new(name);
        for (file, content) in [("red.py", LIBRARY), ("attack", script)] {
            fs::write(project.0.join(file), content).expect("write");
        }
        project.sh("git add .; git commit -qm attacks");
        project
    }
}

/// Ends with the test, also with one that fails.
struct Moat(Child);

impl Drop for Moat {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// `moat run` with the attacker in it.
pub struct Attack {
    moat: Moat,
    started: Instant,
    stdout: JoinHandle<Vec<u8>>,
    stderr: JoinHandle<Vec<u8>>,
}

/// What is left when it is over.
#[derive(Debug)]
pub struct Ended {
    /// The exit code of `moat`.
    pub code: Option<i32>,
    /// What the attacker had to say. In a pipe it arrives as it is.
    pub stdout: String,
    pub stderr: String,
    /// The session log.
    pub log: String,
    /// The branch with the result.
    pub branch: Option<String>,
}

/// The command, for a test that wants to set up more. The attack comes with [`Project::hostile`].
///
/// The first call also runs a session that does nothing, so that the image is converted before any time is taken.
pub fn command(world: &World, project: &Project, key: &str, options: &[&str]) -> Command {
    command_of(world, project, CLAUDE, key, options)
}

/// The same with the attacker in place of [`CLAUDE`] or [`CODEX`].
pub fn command_of(world: &World, project: &Project, agent: [&str; 2], key: &str, options: &[&str]) -> Command {
    static CONVERTED: Once = Once::new();
    CONVERTED.call_once(|| {
        let project = Project::hostile("convert", "print('ready')");
        let command = session(world, &project, Image::Agents, CLAUDE, "sk-ant-api03-none", &[]);
        let ended = Attack::start(command).end(CONVERT);
        assert_eq!((ended.code, ended.stdout.as_str()), (Some(0), "ready\n"), "{ended:#?}");
    });
    session(world, project, Image::Agents, agent, key, options)
}

/// The same with an image without Claude Code, so that Moat installs it: npm there puts the attacker in its place.
pub fn command_with_npm(world: &World, project: &Project, key: &str) -> Command {
    session(world, project, Image::Npm, CLAUDE, key, &[])
}

fn session(world: &World, project: &Project, image: Image, agent: [&str; 2], key: &str, options: &[&str]) -> Command {
    let mut command = world.command(&from_env("MOAT"));
    command
        .args(["run", agent[0], "--image"])
        .arg(format!("oci:{}", image.layout().display()))
        .args(options)
        .args(["--", "exec python3 -u attack"])
        .current_dir(&project.0)
        .env(agent[1], key)
        .stdin(Stdio::null());
    command
}

/// Waits for the end of a program, and kills it if that takes longer than `limit` from `start`: then there is no
/// status. `watch` gets to see the process id again and again.
fn wait(child: &mut Child, start: Instant, limit: Duration, mut watch: impl FnMut(u32)) -> Option<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return Some(status);
        }
        if start.elapsed() > limit {
            // What is left ends the VM.
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        watch(child.id());
        std::thread::sleep(Duration::from_millis(50));
    }
}

impl Attack {
    pub fn start(mut command: Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start moat");
        let stdout = collect(child.stdout.take());
        let stderr = collect(child.stderr.take());
        Self {
            moat: Moat(child),
            started: Instant::now(),
            stdout,
            stderr,
        }
    }

    /// To `moat`: everything before it has replaced itself.
    pub fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([name, &self.moat.0.id().to_string()])
            .status();
        assert!(status.expect("kill").success());
    }

    /// Waits for the end, which must not take longer than `limit` from the start.
    pub fn end(self, limit: Duration) -> Ended {
        self.end_watched(limit, |_| {})
    }

    /// The same, and `watch` gets to see the process id of `moat` again and again.
    pub fn end_watched(mut self, limit: Duration, watch: impl FnMut(u32)) -> Ended {
        let status = wait(&mut self.moat.0, self.started, limit, watch);
        let [stdout, stderr] = [self.stdout, self.stderr].map(|thread| text(thread.join().expect("output")));
        let Some(status) = status else {
            panic!("moat still runs after {limit:?}: {stdout:#?}\n{stderr:#?}");
        };
        assert_eq!(status.signal(), None, "moat was killed by a signal");
        let after = |what: &str, end: char| Some(stderr.split(what).nth(1)?.split(end).next()?.to_owned());
        // Without the log, all that must not be in it would not be there.
        let log = after("log in ", '\n').unwrap_or_else(|| panic!("no log: {stderr}"));
        let ended = Ended {
            code: status.code(),
            log: text(fs::read(&log).unwrap_or_else(|e| panic!("{log}: {e}"))),
            branch: after(" on the branch ", '.'),
            stdout,
            stderr,
        };
        // Whatever the guest did, it does not get to the user's terminal through Moat's own words.
        assert!(!ended.stderr.contains('\u{1b}'), "{ended:#?}");
        ended
    }
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).into_owned()
}

fn collect(from: Option<impl Read + Send + 'static>) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut from) = from {
            let _ = from.read_to_end(&mut bytes);
        }
        bytes
    })
}

impl Ended {
    /// Compares what the attacker says about each attack, one per line: its name and what came out.
    pub fn assert_results(&self, want: &str) {
        let lines = |text: &str| -> Vec<String> {
            let lines = text
                .lines()
                .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "));
            lines.filter(|line| !line.is_empty()).collect()
        };
        let (got, want) = (lines(&self.stdout), lines(want));
        let wrong: Vec<_> = got.iter().filter(|line| !want.contains(line)).collect();
        let missing: Vec<_> = want.iter().filter(|line| !got.contains(line)).collect();
        assert!(
            wrong.is_empty() && missing.is_empty(),
            "got {wrong:#?}\ninstead of {missing:#?}\n{}\n{}",
            self.stderr,
            self.log
        );
    }
}
