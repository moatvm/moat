//! What a session does when the Mac sleeps: `make test-sleep`. Somebody has to put it to sleep and wake it up, so this is
//! no part of the other tests. It needs the internet and `make dist`, but no key: the API refuses the made-up one.
//!
//! Claude Code runs in a terminal meanwhile. Next to it, a program in the VM makes requests all the time, and says what
//! comes of them over a connection that stays open. What came out is written to a file, whether it is good or bad.

#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]
#![cfg(target_os = "macos")]

mod common;

use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::{Project, Terminal, assert_clean, assert_hidden, from_env, get_image, moat};

const KEY: &str = "sk-ant-api03-this-is-not-a-real-key";
const PROBE: &str = include_str!("sleep.py");
/// How long to watch before the Mac sleeps, and once the user is back.
const BEFORE: Duration = Duration::from_secs(10);
const AFTER: Duration = Duration::from_secs(60);
/// Less is not enough to see anything.
const ENOUGH: f64 = 60.0;
/// With this in the environment nobody has to sleep: the test goes on after so many seconds.
const PRETEND: &str = "MOAT_SLEEP_PRETEND";

fn now() -> f64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.expect("a time after 1970").as_secs_f64()
}

/// When the Mac slept, and for how long each time. `Instant` stands still then, and the time of day does not. A Mac that
/// sleeps wakes up now and then without anybody noticing.
fn watch_sleep() -> Arc<Mutex<Vec<(f64, f64)>>> {
    let naps = Arc::<Mutex<Vec<_>>>::default();
    let found = Arc::clone(&naps);
    std::thread::spawn(move || {
        let (mut wall, mut awake) = (now(), Instant::now());
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let slept = now() - wall - awake.elapsed().as_secs_f64();
            (wall, awake) = (now(), Instant::now());
            if slept > 2.0 {
                found.lock().expect("naps").push((wall, slept));
            }
        }
    });
    naps
}

/// The program in the VM, and what it says, with the time at which it arrived.
struct Probe {
    program: Child,
    said: Receiver<(f64, String)>,
}

impl Probe {
    fn start() -> Self {
        let mut program = Command::new(from_env("MOAT"))
            .args(["exec", "--", "python3", "-u", "-c", PROBE])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .expect("moat exec");
        let lines = BufReader::new(program.stdout.take().expect("its output")).lines();
        let (say, said) = channel();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                if say.send((now(), line)).is_err() {
                    break;
                }
            }
        });
        Self { program, said }
    }
}

/// The findings, for the screen and for a file, which has everything up to now also if the rest hangs.
struct Report {
    file: PathBuf,
    text: String,
    bad: usize,
}

impl Report {
    fn note(&mut self, line: &str) {
        println!("{line}");
        let _ = writeln!(self.text, "{line}");
        fs::write(&self.file, &self.text).expect("write the report");
    }

    fn check(&mut self, good: bool, what: &str, found: &str) {
        self.bad += usize::from(!good);
        self.note(&format!("  {}  {what}: {found}", if good { "ok " } else { "BAD" }));
    }
}

/// What somebody would do in a session: new connections, to hosts it already had and to one that is new.
fn look_around(report: &mut Report, new_host: &str) {
    let run = |script: &str| {
        let start = Instant::now();
        let output = moat(&["exec", "--", "sh", "-c", script]);
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&text).trim().replace('\n', " / ");
        (text, start.elapsed().as_secs_f64())
    };
    let code = "curl -sS -m 20 -o /dev/null -w '%{http_code}'";
    for (what, script, want) in [
        ("npm", format!("{code} https://registry.npmjs.org/is-number"), "200"),
        (
            "the API of Anthropic",
            format!(r#"{code} -H "x-api-key: $ANTHROPIC_API_KEY" https://api.anthropic.com/v1/models"#),
            "401",
        ),
        ("a host that is new", format!("{code} {new_host}"), "200"),
        (
            "a gist, which the policy denies",
            format!("{code} -d '{{}}' https://api.github.com/gists"),
            "403",
        ),
    ] {
        let (found, took) = run(&script);
        report.check(found == want, what, &format!("{found} after {took:.1} s"));
    }
    // The host sets it every five seconds.
    let start = Instant::now();
    loop {
        let (clock, took) = run("date +%s.%N");
        // Half of the time that the command took is about when the clock was read.
        let behind = clock.parse::<f64>().map(|clock| now() - took / 2.0 - clock);
        let good = behind.as_ref().is_ok_and(|behind| behind.abs() < 2.0);
        if good || start.elapsed() > Duration::from_secs(15) {
            let found = behind.map_or(clock, |behind| format!("{behind:.1} s behind"));
            return report.check(good, "the clock of the VM", &found);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// What the probe said since `from`. What counts is that it works in the end and since when: the first line can still be
/// from before the Mac slept.
fn judge(report: &mut Report, said: &[(f64, String)], from: f64, since: &str) {
    for (what, about, longest) in [
        ("new", "new connections", 30.0),
        ("kept", "a connection that was open all the time", 30.0),
        ("download", "a download that was running", 90.0),
    ] {
        let lines = said.iter().filter(|(at, _)| *at >= from);
        let mine: Vec<_> = lines
            .filter_map(|(at, line)| Some((at - from, line.strip_prefix(what)?.trim())))
            .collect();
        let errors: Vec<_> = mine.iter().filter(|(_, line)| !line.starts_with("ok")).collect();
        // Since the last error, or since the last long silence.
        let mut works = None;
        let mut last = 0.0;
        for (at, line) in &mine {
            if !line.starts_with("ok") {
                works = None;
            } else if works.is_none() || at - last > 15.0 {
                works = Some(*at);
            }
            last = *at;
        }
        let silent = now() - from - last;
        let mut found = works.map_or("does not work".to_owned(), |at| {
            format!("works {at:.1} s after {since}")
        });
        if silent > 15.0 {
            let _ = write!(found, ", but has said nothing for {silent:.0} s");
        }
        if let Some((at, line)) = errors.first() {
            let _ = write!(
                found,
                ", {} errors, the first {at:.1} s after {since}: {line}",
                errors.len()
            );
        }
        report.check(works.is_some_and(|at| at < longest) && silent <= 15.0, about, &found);
    }
}

#[test]
#[ignore = "somebody has to put the Mac to sleep: make test-sleep"]
fn a_session_survives_the_sleep_of_the_mac() {
    let pretend = std::env::var(PRETEND)
        .ok()
        .map(|seconds| seconds.parse().expect("seconds"));
    let naps = watch_sleep();
    let project = Project::new("sleep");
    get_image(&project);
    let mut command = Command::new(from_env("MOAT"));
    command
        .args(["run", "claude", "--policy", "npm,github-read"])
        .current_dir(&project.0)
        .env("ANTHROPIC_API_KEY", KEY)
        .env("TERM", "xterm-256color");
    let mut terminal = Terminal::new(30, 100, command);
    terminal.wait_for("for shortcuts");
    terminal.type_in(b"a draft");
    terminal.wait_for("draft");
    assert_eq!(assert_hidden(KEY), 1);

    let mut report = Report {
        file: from_env("MOAT_STATE_DIR").join("sleep-report.txt"),
        text: String::new(),
        bad: 0,
    };
    println!("The report: {}", report.file.display());
    let mut probe = Probe::start();
    report.note("Before:");
    std::thread::sleep(BEFORE);
    look_around(
        &mut report,
        "https://github.com/octocat/Hello-World/info/refs?service=git-upload-pack",
    );
    let mut said: Vec<_> = probe.said.try_iter().collect();
    let started = said.first().map_or(0.0, |(at, _)| *at);
    judge(&mut report, &said, started, "the start");
    if report.bad > 0 {
        panic!("this has to work before the Mac sleeps, or the rest says nothing");
    }

    if let Some(seconds) = pretend {
        println!("\nPretending for {seconds} seconds.");
        std::thread::sleep(Duration::from_secs(seconds));
    } else {
        loop {
            println!(
                "\n>>> Put the Mac to sleep now: Apple menu > Sleep. Leave it for at least two minutes (longer is"
            );
            println!(">>> better), wake it up, come back here and press Enter.");
            let mut line = String::new();
            let read = std::io::stdin().read_line(&mut line).expect("the keyboard");
            assert!(read > 0, "this needs a terminal");
            // The watch looks twice a second.
            std::thread::sleep(Duration::from_secs(1));
            let slept: f64 = naps.lock().expect("naps").iter().map(|(_, slept)| slept).sum();
            if slept >= ENOUGH {
                break;
            }
            println!("The Mac has slept for only {slept:.0} seconds.");
        }
    }
    println!("Now this takes about a minute and a half.\n");
    let naps = naps.lock().expect("naps").clone();
    let woke = naps.last().map_or_else(now, |(at, _)| *at);
    report.note("");
    for (at, slept) in &naps {
        report.note(&format!("Slept {slept:.0} s, until {:.0} s before this", now() - at));
    }
    report.note("After:");

    // First what the session has to say. If it is over, the rest is only errors, but these say something, too.
    let list = moat(&["ls"]);
    let list = String::from_utf8_lossy(&list.stdout).into_owned();
    report.check(list.lines().count() == 2, "the session is still there", list.trim());
    look_around(&mut report, "https://api.github.com/repos/octocat/Hello-World");
    std::thread::sleep(AFTER);
    let ended = probe.program.try_wait().expect("wait");
    report.check(ended.is_none(), "a command that was running", &format!("{ended:?}"));
    said.extend(probe.said.try_iter());
    judge(&mut report, &said, woke, "waking up");

    let done = moat(&[
        "exec",
        "--",
        "sh",
        "-c",
        "echo hello >new; git add new; git commit -qm new",
    ]);
    let pulled = moat(&["pull"]);
    let words = String::from_utf8_lossy(&pulled.stderr).trim().replace('\n', " / ");
    report.check(done.status.success() && pulled.status.success(), "moat pull", &words);
    // For whoever has to find out why. The terminal comes after that: it panics if nothing comes.
    let mut details = "\nThe probe:\n".to_owned();
    for (at, line) in &said {
        let _ = writeln!(details, "{at:.1} {line}");
    }
    let logs = fs::read_dir(from_env("MOAT_STATE_DIR").join("sessions")).expect("sessions");
    let logs = logs.filter_map(Result::ok).map(|entry| entry.path());
    let log = logs.max_by_key(|path| fs::metadata(path).and_then(|metadata| metadata.modified()).ok());
    let log = log.and_then(|log| fs::read_to_string(log).ok()).unwrap_or_default();
    let _ = write!(details, "\nThe session log:\n{log}");
    fs::write(&report.file, format!("{}{details}", report.text)).expect("write the report");
    terminal.type_in(b" and more");
    terminal.wait_for("more");
    report.check(true, "the terminal", "still shows what is typed");

    let stopped = moat(&["stop"]);
    let words = String::from_utf8_lossy(&stopped.stderr).trim().replace('\n', " / ");
    report.check(stopped.status.success(), "moat stop", &words);
    let _ = probe.program.wait();
    terminal.finish(Duration::from_secs(60));
    fs::write(&report.file, format!("{}{details}", report.text)).expect("write the report");
    println!("\nThe report: {}", report.file.display());
    assert_clean();
    assert_eq!(report.bad, 0, "see above");
}
