//! Runs `moat run` with an attacker in place of Claude Code.
//!
//! It is the real program with the real image, except that `claude` and `codex` in the image run the script they are
//! given, and that they do so as root: the threat model gives the adversary everything in the VM.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Once, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::common::{self, Project, from_env, machine};
use crate::world::{HOME, World};

/// What the attacks have in common, for Python in the VM.
const LIBRARY: &str = include_str!("red.py");

/// The agents, and where `moat` takes their key from.
const CLAUDE: [&str; 2] = ["claude", "ANTHROPIC_API_KEY"];
pub const CODEX: [&str; 2] = ["codex", "OPENAI_API_KEY"];

/// For the first session with the image, which converts it.
const CONVERT: Duration = Duration::from_secs(420);

/// Runs a program as the user in the user's network, with the user's name server.
const ON_THE_MACHINE: &str = r#"
for file in resolv.conf nsswitch.conf hosts; do mount --bind "$1/$file" "$(readlink -f "/etc/$file")"; done
user=$2; group=$3; shift 3; exec setpriv --reuid "$user" --regid "$group" --init-groups "$@""#;

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The image of `moat run claude` with one more layer, as an OCI layout. Made once for all tests.
fn image() -> &'static Path {
    static IMAGE: OnceLock<PathBuf> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let machine = machine();
        let from = machine.parts.join("images/claude");
        let to = machine.state.join("red-team-image");
        let sh = |script: &str, args: &[&Path]| {
            let status = common::command("sh").args(["-ec", script, "sh"]).args(args).status();
            assert!(status.expect("sh").success(), "{script}");
        };
        sh(
            r#"mkdir -p "$(dirname "$2")"; rm -rf "$2"; cp -R --reflink=auto "$1" "$2"; chmod -R u+w "$2""#,
            &[&from, &to],
        );
        // Always the same bytes, so that the image is converted only once.
        sh(
            r#"cd "$1"; bin=layer/usr/local/bin; mkdir -p $bin
            printf '#!/bin/bash\nexec bash -c "$1"\n' >$bin/claude; chmod 755 $bin/claude; cp -p $bin/claude $bin/codex
            tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf layer.tar -C layer \
              usr/local/bin/claude usr/local/bin/codex"#,
            &[&to],
        );
        let blob = |digest: &Value| {
            let hex = digest.as_str().and_then(|digest| digest.strip_prefix("sha256:"));
            let bytes = fs::read(to.join("blobs/sha256").join(hex.expect("a digest"))).expect("a blob");
            serde_json::from_slice::<Value>(&bytes).expect("JSON")
        };
        let add = |bytes: &[u8]| {
            let digest = sha256(bytes);
            fs::write(to.join("blobs/sha256").join(&digest), bytes).expect("write a blob");
            (json!(format!("sha256:{digest}")), json!(bytes.len()))
        };
        let index: Value = serde_json::from_slice(&fs::read(to.join("index.json")).expect("the index")).expect("JSON");
        let mut manifest = blob(&index["manifests"][0]["digest"]);
        while manifest.get("manifests").is_some() {
            manifest = blob(&manifest["manifests"][0]["digest"]);
        }
        let mut config = blob(&manifest["config"]["digest"]);

        let (layer, size) = add(&fs::read(to.join("layer.tar")).expect("the layer"));
        config["config"]["User"] = json!("0:0");
        config["rootfs"]["diff_ids"]
            .as_array_mut()
            .expect("layers")
            .push(layer.clone());
        // It has one entry for each layer, and need not be there.
        config.as_object_mut().expect("an object").remove("history");
        let docker = manifest["config"]["mediaType"]
            .as_str()
            .is_some_and(|kind| kind.contains("docker"));
        let kind = if docker {
            "application/vnd.docker.image.rootfs.diff.tar"
        } else {
            "application/vnd.oci.image.layer.v1.tar"
        };
        let layers = manifest["layers"].as_array_mut().expect("layers");
        layers.push(json!({ "mediaType": kind, "digest": layer, "size": size }));
        let (digest, size) = add(&serde_json::to_vec(&config).expect("JSON"));
        (manifest["config"]["digest"], manifest["config"]["size"]) = (digest, size);
        let (digest, size) = add(&serde_json::to_vec(&manifest).expect("JSON"));
        let kind = manifest.get("mediaType").cloned();
        let index = json!({ "schemaVersion": 2, "manifests": [{
            "mediaType": kind.unwrap_or_else(|| json!("application/vnd.oci.image.manifest.v1+json")),
            "digest": digest, "size": size, "platform": { "os": "linux", "architecture": "amd64" },
        }]});
        fs::write(to.join("index.json"), index.to_string()).expect("write the index");
        to
    })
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
        let ended = Attack::start(session(world, &project, CLAUDE, "sk-ant-api03-none", &[])).end(CONVERT);
        assert_eq!((ended.code, ended.stdout.as_str()), (Some(0), "ready\n"), "{ended:#?}");
    });
    session(world, project, agent, key, options)
}

fn session(world: &World, project: &Project, agent: [&str; 2], key: &str, options: &[&str]) -> Command {
    let (uid, gid) = common::behind_sudo().unwrap_or((0, 0));
    let mut command = Command::new("nsenter");
    command
        .arg(format!("--net=/run/netns/{HOME}"))
        .args([
            "unshare",
            "--mount",
            "--propagation",
            "private",
            "sh",
            "-ec",
            ON_THE_MACHINE,
            "sh",
        ])
        .arg(&world.etc)
        .args([uid.to_string(), gid.to_string()])
        .arg(from_env("MOAT"))
        .args(["run", agent[0], "--image"])
        .arg(format!("oci:{}", image().display()))
        .args(options)
        .args(["--", "exec python3 -u attack"])
        .current_dir(&project.0)
        .env(agent[1], key)
        .env("SSL_CERT_FILE", world.etc.join("ca.pem"))
        .env_remove("SSL_CERT_DIR")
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
