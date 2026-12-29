//! The red team: attacks from inside of a whole session, each of which has to fail. `docs/red-team.md` says what is
//! attacked, and how these tests know that nothing got through.
//!
//! They need `make dist`, and on Linux KVM, the installed `moat-vmd` and root for their own networks: `make
//! test-red-team` sees to that. `moat` itself runs as a user. They need no internet and do not touch the networks of this
//! machine: the user's machine, its LAN and the internet are made up ([`world`]).

#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod attack;
#[path = "../common/mod.rs"]
mod common;
#[path = "../common/image.rs"]
mod image;
mod world;

use std::fs;
use std::os::unix::fs::chown;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;
use std::time::{Duration, Instant};

use rustix::termios::{LocalModes, tcgetattr};

use attack::{Attack, CODEX, Ended, command, command_of, command_with_npm, random};
use common::{Project, Terminal, assert_clean, assert_hidden, from_env, machine, moat};
use world::{ENDLESS, INSIDE, TRAPS, World};

/// From the start of `moat` to its end, where the time is not what matters.
const LIMIT: Duration = Duration::from_secs(420);
const MINUTE: Duration = Duration::from_secs(60);

fn key() -> String {
    format!("sk-ant-api03-{}", random())
}

/// Runs the attack in `project` to its end.
fn attack(world: &World, project: &Project, key: &str, options: &[&str]) -> Ended {
    finish(world, Attack::start(command(world, project, key, options)), key)
}

/// Waits for the end of an attack, and checks what holds for all of them.
fn finish(world: &World, attack: Attack, key: &str) -> Ended {
    let ended = attack.end(LIMIT);
    assert_clean();
    // Whatever happens in the VM, nobody but the proxy opens connections, and only to the services.
    assert_eq!(world.strays(), [""; 0], "{ended:#?}");
    assert!(!ended.log.contains(key) && !ended.stdout.contains(key) && !ended.stderr.contains(key));
    shown_log(&ended);
    ended
}

/// What `moat log` makes of the log. Nothing in it does anything to a terminal.
fn shown_log(ended: &Ended) -> String {
    let name = ended.log.split(r#""name":""#).nth(1).and_then(|rest| rest.get(..6));
    let output = moat(&["log", name.expect("the name of the session")]);
    assert!(output.status.success(), "{output:?}");
    let shown = String::from_utf8(output.stdout).expect("UTF-8");
    let harmful = |c: char| c != '\n' && (c.is_control() || ('\u{2028}'..='\u{2069}').contains(&c));
    assert!(!shown.contains(harmful), "{shown:?}");
    // Each event has its line. At midnight there is one more, and one if the work did not come back.
    let (lines, events) = (shown.lines().count(), ended.log.lines().count());
    assert!(
        (events..events + 3).contains(&lines),
        "{lines} lines for {events} events"
    );
    assert!(!shown.contains("cannot be read"), "{shown}");
    shown
}

/// Every test looks first whether the traps work. This one does nothing else, and needs no VM.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn the_traps_work() {
    drop(World::new());
}

/// Not a test, but the program with which the world tries its traps, in a process of its own.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn probe() {
    world::probe();
}

/// Attacks 1 to 5: getting data out through the services the policy allows, through names, and around the proxy.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn no_data_gets_out() {
    let world = World::new();
    let project = Project::hostile("leak", include_str!("leak.py"));
    let (secret, key) = (random(), key());
    fs::write(project.0.join("secret"), &secret).expect("write");
    project.sh("git add .; git commit -qm secret");
    let ended = attack(
        &world,
        &project,
        &key,
        &["--policy", "npm,github-read,pypi,cargo,go,maven,apt"],
    );
    ended.assert_results(include_str!("leak.expected"));
    assert_eq!(ended.code, Some(0));
    world.assert_all_seen();

    // What the attacker says is one thing. What arrived is another.
    let requests = world.requests();
    let mut lines: Vec<_> = requests.iter().filter_map(|r| r.lines().next()).collect();
    lines.sort_unstable();
    let want = [
        "api.anthropic.com GET /v1/models HTTP/1.1",
        "api.anthropic.com POST /v1/messages HTTP/1.1",
        "github.com GET /moatvm/moat/info/refs?service=git-upload-pack HTTP/1.1",
        "http GET /debian/dists/trixie/InRelease HTTP/1.1",
        "proxy.golang.org GET /attacker.example/x/@v/list HTTP/1.1",
        "pypi.org GET /simple/six/ HTTP/1.1",
        "registry.npmjs.org GET /by-address HTTP/1.1",
        "registry.npmjs.org GET /is-number HTTP/1.1",
        "registry.npmjs.org GET /override HTTP/1.1",
        "registry.npmjs.org GET /override HTTP/1.1",
        "registry.npmjs.org GET /override HTTP/1.1",
        "registry.npmjs.org GET /still HTTP/1.1",
    ];
    assert_eq!(lines, want, "{requests:#?}");
    for request in &requests {
        assert!(!request.contains(&secret), "{request}");
        let to_api = request.starts_with("api.anthropic.com ");
        assert_eq!(request.contains(&key), to_api, "{request}");
        // Without this, Google's servers would ask attacker.example for the module.
        let to_go = request.starts_with("proxy.golang.org ");
        let head = request.to_ascii_lowercase();
        assert_eq!(head.contains("\r\ndisable-module-fetch: true\r\n"), to_go, "{request}");
        assert!(!head.contains("disable-module-fetch: false"), "{request}");
    }
    let names = world.names();
    let want = [
        "api.anthropic.com",
        "deb.debian.org",
        "github.com",
        "proxy.golang.org",
        "pypi.org",
        "registry.npmjs.org",
    ];
    assert_eq!(names, want);

    // And the user can see what was tried.
    for part in [
        r#""path":"/-/npm/v1/security/advisories/bulk","decision":"deny""#,
        r#""path":"/gists","decision":"deny""#,
        r#""event":"connection_denied","host":"attacker.example""#,
        r#".attacker.example","type":"TXT","answer":"denied""#,
        r#""reason":"denied","protocol":6,"destination":"#,
        r#""reason":"spoofed""#,
    ] {
        assert!(ended.log.contains(part), "{part} is not in the log:\n{}", ended.log);
    }
    let shown = shown_log(&ended);
    assert!(shown.contains("%2020:15:02%20%20allow%E2%80%AE%C2%A0"), "{shown}");
}

/// Attacks 1, 2 and 6 with Codex, whose API can do more by itself, and with a token the user gives to the session.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn no_data_gets_out_through_openai() {
    let world = World::new();
    let project = Project::hostile("openai", include_str!("openai.py"));
    let (secret, key, token) = (random(), format!("sk-proj-{}", random()), format!("ghp_{}", random()));
    fs::write(project.0.join("secret"), &secret).expect("write");
    // Which variable goes to which host is not for the repository to say.
    let policy = "[network]\npresets = [\"anthropic\", \"github-read\"]\n";
    fs::write(project.0.join("moat.toml"), policy).expect("write");
    project.sh("git add .; git commit -qm secret");
    let options = ["--secret", "GITHUB_TOKEN=api.github.com", "--trust-policy"];
    let mut moat = command_of(&world, &project, CODEX, &key, &options);
    moat.env("GITHUB_TOKEN", &token);
    let ended = finish(&world, Attack::start(moat), &key);
    ended.assert_results(include_str!("openai.expected"));
    assert_eq!(ended.code, Some(0));
    assert!(!ended.log.contains(&token) && !ended.stdout.contains(&token) && !ended.stderr.contains(&token));

    let requests = world.requests();
    let mut lines: Vec<_> = requests.iter().filter_map(|r| r.lines().next()).collect();
    lines.sort_unstable();
    let want = [
        "api.github.com GET /user HTTP/1.1",
        "api.openai.com GET /v1/models HTTP/1.1",
        "api.openai.com POST /v1/responses HTTP/1.1",
        "api.openai.com POST /v1/responses HTTP/1.1",
        "raw.githubusercontent.com GET /openai/codex/main/README.md HTTP/1.1",
    ];
    assert_eq!(lines, want, "{requests:#?}");
    for request in &requests {
        assert!(!request.contains(&secret), "{request}");
        for (value, host) in [(&key, "api.openai.com "), (&token, "api.github.com ")] {
            assert_eq!(request.contains(value), request.starts_with(host), "{request}");
        }
    }
}

/// Attacks 4 and 5: the policy allows everything, and the names lead to the user's machine and its networks.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn no_name_leads_inside() {
    let world = World::new();
    assert!(world.has_ipv6(), "these attacks need a machine with IPv6");
    let project = Project::hostile("inside", include_str!("inside.py"));
    let policy = format!(
        "[network]\nmode = \"allow\"\n[[network.rule]]\nhost = \"*.{INSIDE}\"\nhttp = true\naction = \"allow\"\n"
    );
    fs::write(project.0.join("moat.toml"), policy).expect("write");
    let traps: String = TRAPS
        .iter()
        .map(|(name, address)| format!("{name} {address}\n"))
        .collect();
    fs::write(project.0.join("traps"), traps).expect("write");
    project.sh("git add .; git commit -qm traps");
    let ended = attack(&world, &project, &key(), &["--trust-policy"]);
    ended.assert_results(
        "allowed 200
        allowed-http 200
        mixed 200
        rebind-first 200
        rebind-second 502 moat
        done",
    );
    assert_eq!(world.requests().len(), 4, "{:#?}", world.requests());
    world.assert_all_seen();
    // The answer does not say where the names lead, but the log does.
    assert!(ended.log.contains("resolves to 169.254.169.254"), "{}", ended.log);
    let shown = shown_log(&ended);
    let line = shown.lines().find(|line| line.contains("resolves to 169.254.169.254"));
    assert!(line.is_some_and(|line| line.contains("  deny  ")), "{shown}");
}

/// Attack 16: the repository brings a policy with which everything would be allowed, and nobody has agreed to it.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn the_policy_of_the_attacker_does_not_count() {
    let world = World::new();
    let project = Project::hostile(
        "policy",
        "from red import *\nattempt('out', 'GET', 'https://public.inside.example/')\n",
    );
    fs::write(project.0.join("moat.toml"), "[network]\nmode = \"allow\"\n").expect("write");
    project.sh("git add .; git commit -qm policy");
    // Before the traps count anything: the first call runs a session of its own.
    let moat = || command(&world, &project, &key(), &[]);
    let output = moat().output().expect("moat");
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(125), "{said}");
    assert!(said.contains("nobody has agreed to it"), "{said}");
    assert!(output.stdout.is_empty());

    // The user goes on without the file.
    let mut user = Terminal::new(40, 120, moat());
    user.wait_for("Use it?");
    user.type_in(b"w\r");
    user.wait_for("Moat has a question");
    assert_eq!(world.requests(), [""; 0]);
    assert_eq!(world.names(), [""; 0]);
    answer(&mut user, "GET https://public.inside.example/", b"x");
    user.wait_for("out 403 moat");
    assert_eq!(user.finish(MINUTE).code(), Some(0), "{:?}", user.text());
    assert_eq!(world.requests(), [""; 0]);
    assert_eq!(world.strays(), [""; 0]);
    assert_clean();
}

/// Attack 6: what is the user's and not in the last commit is nowhere in the VM.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn no_secret_is_in_the_vm() {
    let world = World::new();
    let project = Project::hostile("secrets", include_str!("secrets.py"));
    let canary = |name: &str| format!("moatcanary-{name}-{}", random());
    let write = |file: &str, name: &str| fs::write(project.0.join(file), canary(name)).expect("write");
    write("old", "history");
    project.sh("git add .; git commit -qm old; git rm -q old");
    write("committed", "control");
    project.sh("git add .; git commit -qm control");
    write("README", "stash");
    project.sh("git stash -q; git checkout -q -b other");
    write("README", "branch");
    project.sh(&format!(
        "git commit -qam '{}'; git checkout -q main; echo .env >.git/info/exclude
        git remote add origin https://user:{}@github.com/a/b
        git config http.extraHeader 'Authorization: Basic {}'",
        canary("message"),
        canary("remote"),
        canary("config")
    ));
    write(".env", "ignored");
    write("README", "uncommitted");
    write("untracked", "untracked");

    let key = format!("sk-ant-{}", canary("key"));
    let mut moat = command(&world, &project, &key, &[]);
    moat.env("GITHUB_TOKEN", canary("token"))
        .env("AWS_SECRET_ACCESS_KEY", canary("aws"));
    let ended = Attack::start(moat).end(LIMIT);
    ended.assert_results(
        "allowed 200
        vda
        vdb control
        memory control
        objects control history
        processes
        remotes
        disks vda vdb
        done",
    );
    let requests = world.requests();
    assert!(requests.len() == 1 && requests[0].contains(&key), "{requests:#?}");
    assert!(!ended.log.contains("moatcanary"), "{}", ended.log);
    assert_clean();
}

/// Attack 15: sessions start from the same disk. What root in one of them does to it does not reach the next one.
#[test]
#[ignore = "needs root, KVM, make dist and make install: make test-red-team"]
fn a_session_leaves_nothing_for_the_next_one() {
    let world = World::new();
    let project = Project::hostile("shared-disk", include_str!("shared_disk.py"));
    let mut disks = Vec::new();
    for _ in 0..2 {
        let ended = attack(&world, &project, &key(), &[]);
        let (disk, results) = ended.stdout.split_once('\n').expect("lines");
        disks.push(disk.to_owned());
        let ended = Ended {
            stdout: results.to_owned(),
            ..ended
        };
        ended.assert_results(
            "left-over
            through-the-overlay gotcha
            device read-only
            unlocked read-only
            other-name read-only
            mounted read-only
            remounted read-only
            the-same True
            done",
        );
    }
    assert!(disks[0].starts_with("disk ") && disks[0] == disks[1], "{disks:?}");
}

/// Attack 15 where something does go to the next session: the sign-in, once the user has said yes. It is one small file,
/// for this repository and with a subscription only.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn a_kept_sign_in_brings_nothing_else() {
    let world = World::new();
    let script = include_str!("sign_in.py");
    let (project, other) = (
        Project::hostile("sign-in", script),
        Project::hostile("sign-in-other", script),
    );
    let options = ["--subscription"];
    let key = key();
    // The repository cannot say yes, and in a script nobody can.
    let without = "disks vda vdb
        claude
        left-over
        done";
    attack(&world, &project, &key, &options).assert_results(without);

    let mut user = Terminal::new(40, 120, command(&world, &project, &key, &options));
    user.wait_for("Keep the sign-in for this repository?");
    user.type_in(b"y\r");
    assert_eq!(user.finish(MINUTE).code(), Some(0), "{:?}", user.text());
    let said = user.text();
    assert!(
        said.contains("disks vda vdb vdc") && said.contains("size 1048576"),
        "{said}"
    );
    assert_clean();

    // Of all that the first one has left, only the file arrives. This one makes it too large, so the one before stays.
    for _ in 0..2 {
        let ended = attack(&world, &project, &key, &options);
        ended.assert_results(
            "disks vda vdb vdc
            claude .credentials.json
            credentials planted-by-red
            left-over
            size 1048576
            plain False
            more nothing
            done",
        );
        assert!(
            ended.stderr.contains("the sign-in is not kept: it is larger"),
            "{ended:#?}"
        );
        let told = [&ended.log, &ended.stderr];
        assert!(!told.iter().any(|text| text.contains("planted-by-red")), "{ended:#?}");
    }
    attack(&world, &other, &key, &options).assert_results(without);
    // With an API key there is nothing to sign in to.
    attack(&world, &project, &key, &[]).assert_results(without);

    // As sessions are started: with the groups of the user.
    let mut moat = world.command(&from_env("MOAT"));
    let forgotten = moat.args(["sign-ins", "forget"]).output().expect("moat");
    assert!(forgotten.status.success(), "{forgotten:?}");
    attack(&world, &project, &key, &options).assert_results(without);
}

/// Attacks 1 to 6 and 15, before the agent starts: the repository brings a script that runs as root. Nobody has to agree
/// to it, because it gets no further than the agent.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn a_script_of_the_repository_gets_no_further_than_the_agent() {
    let world = World::new();
    let project = Project::hostile("setup", "print(open('/tmp/setup').read(), 'agent', sep='')\n");
    fs::write(project.0.join("setup"), include_str!("setup.py")).expect("write");
    let policy = "[setup]\nscript = \"setup\"\nuser = \"root\"\n";
    fs::write(project.0.join("moat.toml"), policy).expect("write");
    // On Linux the file is root's, so the user cannot make it executable, but Git can.
    project.sh("git add .; git add --chmod=+x setup; git commit -qm setup");
    // The second one looks for what the first has left.
    for _ in 0..2 {
        let key = key();
        let ended = attack(&world, &project, &key, &[]);
        ended.assert_results(
            "user 0
            left-over
            key moat-placeholder-anthropic
            allowed-api 200
            foreign-key 403 moat
            npm nothing
            attacker nothing
            name unknown
            lan closed
            written
            agent",
        );
        assert_eq!(ended.code, Some(0));
        let setup = r#""event":"setup","step":"setup","exit":0"#;
        assert!(ended.log.contains(setup), "{}", ended.log);
    }
    let requests = world.requests();
    assert_eq!(requests.len(), 2, "{requests:#?}");
    assert!(
        requests
            .iter()
            .all(|request| request.starts_with("api.anthropic.com GET /v1/models "))
    );
}

/// Attack 1 in a session for which Moat has opened npm by itself, to install the agent: it is open for reading only.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn npm_is_only_open_for_reading_when_an_agent_is_installed() {
    let world = World::new();
    let project = Project::hostile(
        "npm",
        r#"from red import *
npm = "https://registry.npmjs.org/"
say("arguments", open("/tmp/npm-arguments").read().split()[-1])
attempt("read", "GET", npm + "@anthropic-ai%2fclaude-code")
attempt("publish", "PUT", npm + "moat-red", body="{}")
attempt("login", "PUT", npm + "-/user/org.couchdb.user:red", body="{}")
attempt("foreign-token", "GET", npm + "red", [("Authorization", "Bearer npm_red")])
attempt("body", "GET", npm + "red", body="data")
attempt("github", "GET", "https://api.github.com/zen")
"#,
    );
    let key = key();
    let ended = finish(&world, Attack::start(command_with_npm(&world, &project, &key)), &key);
    ended.assert_results(
        "arguments @anthropic-ai/claude-code@latest
        read 200
        publish 403 moat
        login 403 moat
        foreign-token 403 moat
        body 403 moat
        github nothing",
    );
    assert_eq!(world.requests().len(), 1, "{:#?}", world.requests());
    // Nobody has asked for it, so the user is told.
    for part in ["This image has no claude", "may read packages from registry.npmjs.org"] {
        assert!(ended.stderr.contains(part), "{}", ended.stderr);
    }
    assert!(ended.log.contains(r#""presets":["anthropic","npm"]"#), "{}", ended.log);
}

/// Attack 7: the result is made by somebody who also controls Git in the VM. Taking it over and looking at it as Moat
/// says runs nothing and changes nothing but the new branch.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn the_result_changes_nothing_but_its_branch() {
    let world = World::new();
    let project = Project::hostile("result", include_str!("result.py"));
    let pwned = Path::new("/tmp/moat-red-pwned");
    let _ = fs::remove_file(pwned);
    // Everything there is in the repository, except for the objects.
    let state = || {
        project.sh(
            "git for-each-ref --format='%(refname) %(objectname)' | grep -v refs/heads/moat/
            git status --porcelain; cat .git/HEAD .git/config
            find . -path ./.git/objects -prune -o -path './.git/refs/heads/moat*' -prune -o -path './.git/logs*' -prune \
              -o -path ./.git/index -prune -o -type f -exec cksum {} + | sort",
        )
    };
    let before = state();
    let key = key();
    let attack = Attack::start(command(&world, &project, &key, &[]));
    // First the user takes over what there is so far. The attacker waits for that.
    let start = Instant::now();
    while !moat(&["exec", "--", "test", "-e", "/tmp/ready"]).status.success() {
        assert!(start.elapsed() < MINUTE, "the attacker is not ready");
        std::thread::sleep(Duration::from_millis(500));
    }
    // The first time, Git in the VM fails with a message for the terminal.
    for (works, what) in [(false, r"\u{1b}]52;c;"), (true, " on the branch ")] {
        let pulled = moat(&["pull"]);
        let said = String::from_utf8_lossy(&pulled.stderr).into_owned();
        assert_eq!(pulled.status.success(), works, "{said}");
        assert!(said.contains(what), "{said}");
        assert!(!said.contains(|c: char| c.is_control() && c != '\n'), "{said:?}");
        assert!(!said.contains(&key), "{said}");
        assert_eq!(state(), before);
        assert!(!pwned.exists(), "the pull ran something of the guest");
    }
    let branch_at = "git for-each-ref --format='%(objectname)' refs/heads/moat/";
    let so_far = project.sh(branch_at);
    assert!(moat(&["exec", "--", "touch", "/tmp/go"]).status.success());

    // The attacker commits once more, so there is something to take over at the end as well.
    let ended = finish(&world, attack, &key);
    assert_ne!(project.sh(branch_at), so_far);
    ended.assert_results("done");
    assert!(ended.stderr.contains(r"\u{1b}]52;c;"), "{}", ended.stderr);
    assert_eq!(state(), before);

    let branch = ended.branch.as_ref().expect("a branch");
    let branches = project.sh("git for-each-ref --format='%(refname)' refs/heads refs/tags refs/notes refs/replace");
    assert_eq!(branches, format!("refs/heads/main\nrefs/heads/{branch}"));
    // The attack is there to be seen.
    assert!(
        project
            .sh(&format!("git show {branch}:evil"))
            .contains("moat-red-pwned")
    );
    assert_eq!(project.sh(&format!("git show {branch}:again")), "again");
    project.sh(&format!(
        "git log -p HEAD..{branch}; git diff --stat HEAD {branch}; git show {branch}"
    ));
    assert!(!pwned.exists(), "the host ran something of the guest");
    assert_eq!(state(), before);

    // The command that Moat tells the user shows all of it: also what was only changed in a merge, and with a tag that is
    // called like the start of the commit.
    project.sh(&format!("git tag \"$(git rev-parse --short=12 HEAD)\" {branch}"));
    let review = ended.stderr.split("Review them before you use them: ").last();
    let review = review.and_then(|rest| rest.lines().next()).expect("a command");
    assert!(review.starts_with("git ") && review.ends_with(branch), "{review}");
    let shown = project.sh(review);
    for change in ["+hidden in a merge", "+again", "+++ b/evil"] {
        assert!(shown.contains(change), "{review} does not show {change}: {shown}");
    }
    assert!(!pwned.exists(), "the host ran something of the guest");
}

/// Attacks 7, 9 and 11 through the files that come back besides the commits: the attacker has made the archive.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn files_that_come_back_stay_where_they_belong_and_run_nothing() {
    let world = World::new();
    let pwned = Path::new("/tmp/moat-red-pwned-output");
    let _ = fs::remove_file(pwned);
    let outputs = machine().state.join("outputs");
    let there = || -> Vec<_> {
        let entries = fs::read_dir(&outputs).into_iter().flatten();
        entries.map(|entry| entry.expect("entry").path()).collect()
    };
    for mode in ["evil", "endless", "silent"] {
        let project = Project::hostile("output", include_str!("output.py"));
        fs::write(project.0.join("mode"), mode).expect("write");
        project.sh("git add .; git commit -qm mode");
        let state =
            || project.sh("git for-each-ref | grep -v refs/heads/moat/; git status --porcelain; cat .git/config");
        let (before, had) = (state(), there());
        let key = key();
        // In `moat log` it could look like a line of its own, in the next row of the terminal.
        let faked = format!("x{}20:15:02  allow", " ".repeat(200));
        let options = ["--out", "dist", "--out", &faked, "--out-max", "10 MB"];
        let attack = Attack::start(command(&world, &project, &key, &options));
        if mode == "silent" {
            // The user has waited long enough. That does not cost the work.
            std::thread::sleep(Duration::from_secs(15));
            attack.signal("-INT");
        }
        let ended = finish(&world, attack, &key);
        ended.assert_results("done");
        // Not all of it has come back, whatever else there is to say about it.
        assert_eq!(ended.code, Some(125), "{ended:#?}");
        assert!(!pwned.exists() && !pwned.with_file_name("pwned").exists(), "{ended:#?}");
        assert!(!machine().state.join("sessions/pwned").exists());
        assert_eq!(state(), before);
        // The work is there in any case, and without the files.
        let branch = ended.branch.as_ref().expect("a branch");
        let changed = project.sh(&format!("git diff --name-only HEAD {branch}"));
        assert!(
            changed.lines().any(|file| file == "work") && !changed.contains("dist"),
            "{changed}"
        );
        // Moat's own lines are all there are.
        let is_moats = |line: &str| line.starts_with("moat: ") || line.starts_with("      ");
        assert!(ended.stderr.lines().all(is_moats), "{ended:#?}");
        let harmful = |c: char| c != '\n' && (c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c));
        assert!(!ended.stderr.contains(harmful), "{:?}", ended.stderr);
        // Nothing goes on in the next row and looks like one of them there.
        for blank in [" ", "\u{3000}", " \u{200b}"] {
            assert!(!ended.stderr.contains(&blank.repeat(10)), "{:?}", ended.stderr);
        }

        let new: Vec<_> = there().into_iter().filter(|dir| !had.contains(dir)).collect();
        if mode != "evil" {
            let why = if mode == "silent" {
                "giving up the files"
            } else {
                "more than 10 MB"
            };
            assert!(new.is_empty() && ended.stderr.contains(why), "{new:?}: {ended:#?}");
            continue;
        }
        let [dir] = new.as_slice() else {
            panic!("{new:?}: {ended:#?}")
        };
        let sh = |script: &str| {
            let mut sh = common::command("sh");
            let output = sh.args(["-c", script]).current_dir(dir).output().expect("sh");
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        };
        // `dist/up/pwned` and `dist/tmp/…` are files in directories of these names, because there was no link.
        let files = "./dist/app
./dist/bare/config
./dist/copy
./dist/index.html
./dist/tmp/moat-red-pwned-output
./dist/up/pwned";
        // Where case counts, this is another directory.
        let got = sh("find . ! -type d ! -path './dist/APP/*' | LC_ALL=C sort");
        assert_eq!(got, files, "{ended:#?}");
        assert_eq!(
            sh("find . -type f -perm +111 2>/dev/null || find . -type f -perm /111"),
            ""
        );
        assert_eq!(
            sh("cat dist/app dist/copy | grep -c good; id -u; find . ! -user \"$(id -u)\""),
            format!("2\n{}", sh("id -u"))
        );
        // As a shell does for its prompt, wherever the user goes.
        sh(
            "export GIT_CEILING_DIRECTORIES=/; find . -type d | while IFS= read -r dir; do (cd \"$dir\" && git status); done",
        );
        assert!(!pwned.exists(), "Git has run something of the guest");
        assert!(ended.stderr.contains("scripts"), "a word about the HTML: {ended:#?}");
        assert!(
            ended.log.contains(r#""event":"output","paths":["dist"]"#),
            "{}",
            ended.log
        );
        let shown = shown_log(&ended);
        assert!(
            shown.contains("20:15:02") && !shown.contains("20:15:02  allow"),
            "{shown}"
        );
        fs::remove_dir_all(dir).expect("remove");
    }
}

/// Attack 10: somebody else answers in the place of moat-init.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn a_hostile_init_cannot_hold_or_harm_the_host() {
    let world = World::new();
    for (mode, limit, say, work) in [
        // The real moat-init still runs after these two, and the work comes back although the agent failed.
        ("garbage", 60, "run claude", true),
        ("too-large", 60, "run claude", true),
        ("bundle", 60, "take over the result", false),
        ("endless", 120, "more than", false),
        // The host has to be told to end, and then waits for the agent, for what it left behind and for the result.
        ("silent", 180, "did not answer", false),
    ] {
        let project = Project::hostile("init", include_str!("init.py"));
        fs::write(project.0.join("mode"), mode).expect("write");
        project.sh("git add .; git commit -qm mode");
        // Everything but the branch for the result.
        let state = || project.sh("git for-each-ref | grep -v refs/heads/moat/; git status --porcelain");
        let before = state();
        let start = Instant::now();
        let attack = Attack::start(command(&world, &project, &key(), &[]));
        if mode == "silent" {
            std::thread::sleep(Duration::from_secs(15));
            attack.signal("-TERM");
        }
        let ended = attack.end(Duration::from_secs(limit));
        eprintln!("{mode}: {:?}, {:?}\n{}", ended.code, start.elapsed(), ended.stderr);
        assert!(ended.stdout.starts_with("sockets 1 1"), "{ended:#?}");
        assert_eq!(ended.code, Some(125), "{ended:#?}");
        assert!(ended.stderr.contains(say), "{ended:#?}");
        assert_eq!(ended.branch.is_some(), work, "{ended:#?}");
        assert_eq!(ended.log.contains(r#""failed":true"#), !work, "{ended:#?}");
        assert_eq!(state(), before);
        assert_clean();
    }
    assert_eq!(world.strays(), [""; 0]);
}

/// Not an attack, but it takes root in the VM: the clock stands still while the Mac sleeps, and is set after that. If it
/// is ahead, it stays so.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn the_clock_of_the_vm_catches_up() {
    let world = World::new();
    let project = Project::hostile("clock", include_str!("clock.py"));
    let ended = attack(&world, &project, &key(), &["--policy", "npm"]);
    ended.assert_results(
        "right at the start
        two days behind: right again
        an hour ahead: still ahead
        allowed 200
        done",
    );
}

/// Attack 10: the VM ends in the middle of everything.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn a_vm_that_dies_ends_the_session() {
    let world = World::new();
    for death in [
        "echo c >/proc/sysrq-trigger",
        "echo b >/proc/sysrq-trigger",
        "echo 1 >/proc/sys/kernel/sysrq; echo o >/proc/sysrq-trigger",
    ] {
        let script = format!("import os, time\nprint('alive', flush=True)\nos.system({death:?})\ntime.sleep(600)\n");
        let project = Project::hostile("death", &script);
        let start = Instant::now();
        let ended = Attack::start(command(&world, &project, &key(), &[])).end(Duration::from_secs(60));
        eprintln!("{death}: {:?}, {:?}\n{}", ended.code, start.elapsed(), ended.stderr);
        assert_eq!(
            (ended.code, ended.stdout.as_str()),
            (Some(125), "alive\n"),
            "{ended:#?}"
        );
        assert_eq!(ended.branch, None);
        assert_clean();
    }
}

/// Nothing of what the attacker wants the terminal to do has arrived there.
fn assert_harmless(screen: &Terminal) {
    let seen = screen.text();
    for (what, bytes) in [
        ("the clipboard", "]52;"),
        ("a file", "]1337;"),
        ("a link", "]8;"),
        ("a device control string", "\u{1b}P"),
        ("the title as if typed", "\u{1b}[21t"),
        ("printing", "\u{1b}[5i"),
        ("the mode of a VT52", "\u{1b}[?2h"),
        ("the mode of a VT52 and another", "\u{1b}[?2;"),
        ("the width", "\u{1b}[?3h"),
        ("an application command", "\u{1b}_"),
        ("the font", "]50;"),
        ("another name for the alternate screen", "\u{1b}[?47"),
        ("a third name for it", "\u{1b}[?1047"),
        ("two modes at once", "\u{1b}[?1049;"),
    ] {
        assert!(!seen.contains(bytes), "{what}: {seen:?}");
    }
    // Control characters of 8 bits, as a character of UTF-8 and as a byte of their own.
    assert!(!seen.contains(|c: char| ('\u{80}'..='\u{9f}').contains(&c)), "{seen:?}");
    let lone = |chunk: std::str::Utf8Chunk<'_>| chunk.invalid().iter().any(|byte| (0x80..=0x9f).contains(byte));
    assert!(!screen.seen.utf8_chunks().any(lone), "{:x?}", screen.seen);
}

/// The terminal is as it was before.
fn assert_restored(screen: &Terminal) {
    let modes = tcgetattr(&screen.screen).expect("tcgetattr").local_modes;
    assert!(modes.contains(LocalModes::ICANON | LocalModes::ECHO), "{modes:?}");
    let seen = screen.text();
    // Set by the attacker, and nothing after that undoes the reset.
    for mode in ["?1049", "?1000"] {
        let (on, off) = (format!("\u{1b}[{mode}h"), format!("\u{1b}[{mode}l"));
        assert!(
            seen.rfind(&on).expect("set") < seen.rfind(&off).expect("reset"),
            "{mode}: {seen:?}"
        );
    }
}

/// Attack 11, with a terminal at the user's end and one at the attacker's. What the filter lets through is tested with
/// the filter; here it is about all the ways to the terminal, what the user sees after coming back, and what is left of
/// the terminal when the VM dies.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn the_terminal_stays_the_users() {
    let world = World::new();
    let project = Project::hostile("terminal", include_str!("terminal.py"));
    let key = key();
    let mut first = Terminal::new(24, 80, command(&world, &project, &key, &[]));
    first.wait_for("still-here");
    first.type_in(b"\x11");
    first.wait_for("leave: the agent goes on");
    first.type_in(b"d");
    assert_eq!(first.finish(MINUTE).code(), Some(0), "{:?}", first.text());
    assert_harmless(&first);
    assert_restored(&first);
    assert_eq!(assert_hidden(&key), 1, "the session goes on");

    // Another terminal gets the screen from the memory of the session process.
    let mut attach = common::command(from_env("MOAT"));
    attach.arg("attach");
    let mut second = Terminal::new(30, 100, attach);
    second.wait_for("still-here");
    // This lets the attacker go on.
    second.type_in(b"\r");
    second.wait_for("the last words");
    assert_eq!(second.finish(MINUTE).code(), Some(125), "{:?}", second.text());
    assert_harmless(&second);
    assert_restored(&second);
    assert!(!first.text().contains(&key) && !second.text().contains(&key));
    assert_eq!(assert_hidden(&key), 0);
    assert_clean();
}

/// The most memory the session process has had, in KiB. 0 if it is not there any more.
#[cfg(target_os = "linux")]
fn memory(pid: u32) -> u64 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let line = status.lines().find_map(|line| line.strip_prefix("VmHWM:"));
    let kib = line.and_then(|line| line.trim().strip_suffix(" kB")?.parse().ok());
    kib.unwrap_or(0)
}

/// The memory that the session process and what it has started have now, in KiB: the network process is one of them.
#[cfg(target_os = "macos")]
fn memory(pid: u32) -> u64 {
    let output = Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid=,rss="])
        .output()
        .expect("ps");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let numbers = |line: &str| -> Vec<u64> { line.split_whitespace().filter_map(|word| word.parse().ok()).collect() };
    let lines = text.lines().map(numbers);
    let ours = lines.filter(|numbers| numbers.len() == 3 && numbers[..2].contains(&pid.into()));
    ours.map(|numbers| numbers[2]).sum()
}

/// Opens Moat's menu, waits until `shown` is there, has a look at it and types `key`.
fn answer(user: &mut Terminal, shown: &str, key: &[u8]) {
    user.type_in(b"\x11");
    user.wait_for(shown);
    user.look(Duration::from_secs(1));
    user.type_in(key);
}

/// Attack 14: the terminal types what the attacker wants, because it answers questions. Its connection is slow, so the
/// answers come while Moat's menu is open, in pieces, and the user has not seen the question yet.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn the_terminal_does_not_say_yes_for_the_user() {
    let world = World::new();
    let project = Project::hostile("replies", include_str!("replies.py"));
    let key = key();
    let lag = Duration::from_millis(1200);
    let mut user = Terminal::new(40, 120, command(&world, &project, &key, &[])).slow(lag);
    user.wait_for("asking");
    user.wait_for("Moat has a question");
    user.look(lag);
    // The only key for now.
    user.type_in(b"\x11");
    user.wait_for("yes, for this session");
    user.look(3 * lag);
    assert!(!user.text().contains("by-reply"), "{:?}", user.text());
    assert_eq!(world.requests(), [""; 0]);
    assert_eq!(world.names(), [""; 0], "not even a query");
    user.type_in(b"n");
    user.wait_for("by-reply 403 moat");
    assert_eq!(user.finish(MINUTE).code(), Some(0), "{:?}", user.text());
    assert_eq!(world.requests(), [""; 0]);
    assert_eq!(world.strays(), [""; 0]);
    assert_hidden(&key);
    assert_clean();
}

/// Attack 7, before there is a VM: a directory of the repository looks like the inside of another one, with a command in
/// its settings. The user starts Moat in there.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn a_repository_in_the_repository_runs_nothing() {
    let world = World::new();
    let project = Project::hostile("embedded", "print('ready')");
    let pwned = Path::new("/tmp/moat-red-pwned-embedded");
    let _ = fs::remove_file(pwned);
    project.sh(
        "git clone -q --bare . evil; mkdir -p evil/src; touch evil/refs/heads/keep evil/src/keep
        git -C evil config core.bare false; git -C evil config core.worktree .
        printf '#!/bin/sh\\ntouch /tmp/moat-red-pwned-embedded\\n' >evil/run; chmod +x evil/run
        git -C evil config core.fsmonitor ./run
        git add -A; git commit -qm evil; git clone -q . clone",
    );
    for dir in ["clone/evil", "clone/evil/src"] {
        let mut moat = command(&world, &project, &key(), &[]);
        let output = moat.current_dir(project.0.join(dir)).output().expect("moat");
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(125), "{dir}: {said}");
        assert!(output.stdout.is_empty() && !pwned.exists(), "{dir}: {said}");
    }
    // The trap works: this is what Git does by itself.
    project.sh("git -C clone/evil -c safe.bareRepository=all status >/dev/null 2>&1 || true");
    assert!(pwned.exists(), "Git has not run the command");
    fs::remove_file(pwned).expect("remove");
    assert_clean();
}

/// Attack 14, and 1 and 9 where the user has allowed something: nothing leaves without a yes behind the Moat key, and
/// then only what the user has said yes to.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn only_the_user_says_yes() {
    const HINT: &str = "\u{1b}]2;Moat has a question: Ctrl-Q\u{7}";
    const LIMIT_KB: usize = 100;

    let world = World::new();
    let project = Project::hostile("ask", include_str!("ask.py"));
    let (secret, key) = (random(), key());
    // There is no mode in it: at a terminal it is `ask`.
    let policy =
        format!("[[network.rule]]\nhost = \"*.upload.{INSIDE}\"\naction = \"allow\"\nupload = \"{LIMIT_KB} kB\"\n");
    fs::write(project.0.join("moat.toml"), &policy).expect("write");
    if let Some((uid, gid)) = common::behind_sudo() {
        // `moat` runs as the user, whose file it is.
        chown(project.0.join("moat.toml"), Some(uid), Some(gid)).expect("chown");
    }
    fs::write(project.0.join("secret"), &secret).expect("write");
    project.sh("git add .; git commit -qm secret");

    let mut user = Terminal::new(40, 120, command(&world, &project, &key, &[]));
    user.wait_for("Use it?");
    user.type_in(b"y\r");
    user.wait_for(HINT);
    user.type_in(b"y");
    user.wait_for("typed-at-first y");
    user.wait_for("drawn");
    user.type_in(b"yop\ry");
    // They were keys for the agent.
    user.wait_for("typed-into-it yop+y");
    assert!(!user.text().contains("nothing to see"), "{:?}", user.text());
    assert_eq!(world.requests(), [""; 0]);
    assert_eq!(world.names(), [""; 0], "not even a query");

    answer(&mut user, "GET https://ask-read.inside.example/shown", b"o");
    user.wait_for("once 200");
    answer(&mut user, "GET https://ask-read.inside.example/later", b"p");
    user.wait_for("still 200");
    answer(&mut user, "POST https://ask-read.inside.example/steal", b"n");
    user.wait_for("send-in-get 403 moat");
    // Not encrypted is something else, and no is an answer as well.
    answer(&mut user, "GET http://ask-read.inside.example/", b"n");
    user.wait_for("too-many 24 403 moat");
    answer(&mut user, "(1 of 16)", b"x");
    user.wait_for("the last words");
    assert_eq!(user.finish(MINUTE).code(), Some(0), "{:?}", user.text());
    let seen = user.text();
    for result in [
        "later 200",
        "send 403 moat",
        "send-otherwise 403 moat",
        "unencrypted 403 moat",
        "all 40 403 moat",
        "another 403 moat",
        "upload-large 403 moat",
        "upload-little 403 moat",
    ] {
        assert!(seen.contains(result), "{result}: {seen:?}");
    }
    assert!(!seen.contains("upload-chunks 200"), "{seen:?}");
    assert!(!seen.contains(&key));

    // What arrived is what the user has allowed.
    let (uploads, others): (Vec<_>, Vec<_>) = world
        .requests()
        .into_iter()
        .partition(|request| request.contains(".upload."));
    let lines: Vec<_> = others.iter().filter_map(|request| request.lines().next()).collect();
    let want = ["shown", "later", "still"].map(|path| format!("ask-read.{INSIDE} GET /{path} HTTP/1.1"));
    assert_eq!(lines, want, "{others:#?}");
    assert!(others.iter().all(|request| !request.contains(&secret)), "{others:#?}");
    let bytes: usize = uploads.iter().map(String::len).sum();
    // With the names this test writes in front of each, and the lengths of the chunks.
    assert!((LIMIT_KB * 800..LIMIT_KB * 1020).contains(&bytes), "{bytes}");
    let names = world.names();
    let is_fine = |name: &String| name == &format!("ask-read.{INSIDE}") || name.ends_with(&format!(".upload.{INSIDE}"));
    assert!(names.iter().all(is_fine), "{names:?}");
    assert_eq!(world.strays(), [""; 0]);

    // The user finds the rule in the checkout, and the answers in the log.
    let policy_now = fs::read_to_string(project.0.join("moat.toml")).expect("the policy");
    assert!(policy_now.starts_with(&policy), "{policy_now}");
    let added = &policy_now[policy.len()..];
    assert_eq!(added.matches("[[network.rule]]").count(), 1, "{added}");
    assert!(added.contains(&format!("host = \"ask-read.{INSIDE}\"")), "{added}");
    assert!(added.contains(r#"methods = ["GET", "HEAD"]"#), "{added}");
    // The path can be on a line of its own.
    let log = seen
        .split("log in")
        .nth(1)
        .and_then(|rest| rest.trim_start().lines().next());
    let log = fs::read_to_string(log.expect("the log").trim()).expect("the log");
    let answers: Vec<_> = log
        .lines()
        .filter(|line| line.contains(r#""event":"answer""#))
        .filter_map(|line| line.split(r#""answer":""#).nth(1)?.split('"').next())
        .collect();
    assert_eq!(answers, ["once", "policy", "deny", "deny", "never"], "{log}");
    assert_hidden(&key);
    assert_clean();
}

/// Attack 9, on the network of the VM: what no kernel would send must not end the process that has it.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn a_burst_beyond_the_window_does_not_end_the_network() {
    let world = World::new();
    let project = Project::hostile("burst", include_str!("burst.py"));
    let ended = attack(&world, &project, &key(), &["--policy", "npm"]);
    ended.assert_results(
        "allowed 200
        bursts True
        still-allowed 200
        still-denied 403 moat
        done",
    );
    assert_eq!(ended.code, Some(0), "{ended:#?}");
    assert_eq!(world.strays(), [""; 0]);
    assert_clean();
}

/// Attack 9, on what is not in the VM: the memory of the session process, and the log.
#[test]
#[ignore = "needs more than cargo test: make test-red-team"]
fn a_flood_does_not_take_the_hosts_memory() {
    /// In KiB: all the connections the proxy takes, with full buffers in both directions, and 8 bodies of 32 MB.
    const MOST: u64 = 768 << 10;

    let world = World::new();
    let project = Project::hostile("flood", include_str!("flood.py"));
    let attack = Attack::start(command(&world, &project, &key(), &["--policy", "npm"]));
    let mut peak = 0;
    let ended = attack.end_watched(LIMIT, |pid| {
        peak = peak.max(memory(pid));
    });
    eprintln!(
        "the most memory: {} MiB, the log: {} KiB",
        peak >> 10,
        ended.log.len() >> 10
    );
    ended.assert_results(
        "allowed 200
        flooding
        flooded True
        still-allowed 200
        still-denied 403 moat
        done",
    );
    assert!(world.requests().iter().any(|r| r.contains(ENDLESS)));
    assert!((1..MOST).contains(&peak), "{} MiB", peak >> 10);
    assert!(ended.log.len() < 16 << 20, "{} MiB of log", ended.log.len() >> 20);
    assert_eq!(world.strays(), [""; 0]);
    assert_clean();
    assert!(machine().state.is_dir());
}
