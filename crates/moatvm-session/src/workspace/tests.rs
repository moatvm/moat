//! The way of a repository into the guest and back, with the real `moat-init` server but without a VM: the guest is this
//! machine. The second half plays the attacker, who may write anything into the bundle.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, LazyLock};

use moatvm_init::processes::Processes;
use moatvm_init::serve::Server;
use moatvm_policy::Rule;
use rustix::process::{getegid, geteuid};

use super::*;
use crate::output::{self, Target, Unpacked, Wanted};

/// Where the guest's server listens, in the process that [`GUEST`] starts.
const SOCKET: &str = "MOAT_TEST_GUEST_SOCKET";

/// One server for all tests. It collects every child of its process, so it needs one of its own.
static GUEST: LazyLock<PathBuf> = LazyLock::new(|| {
    let socket = std::env::temp_dir().join(format!("moat-workspace-guest-{}.sock", std::process::id()));
    let _ = fs::remove_file(&socket);
    let child = Command::new(std::env::current_exe().expect("this program"))
        .args(["--exact", "--ignored", "workspace::tests::guest_process"])
        .env(SOCKET, &socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("start the guest");
    // Its standard input stays open as long as this process lives.
    std::mem::forget(child);
    // That the file is there is not enough: it is made a moment before anybody listens.
    while UnixStream::connect(&socket).is_err() {
        std::thread::sleep(Duration::from_millis(5));
    }
    socket
});

#[test]
#[ignore = "not a test, but the guest of the others"]
fn guest_process() {
    let Some(socket) = std::env::var_os(SOCKET) else {
        return;
    };
    let server = Arc::new(Server {
        processes: Processes::new().expect("reaper"),
        hostname: "vm".to_owned(),
        started_us: 1,
        ready_us: 2,
        shutdown: Box::new(|_| {}),
    });
    let listener = UnixListener::bind(&socket).expect("listen");
    std::thread::spawn(move || server.run(|| Ok(listener.accept()?.0)));
    let _ = io::stdin().read_to_end(&mut Vec::new());
    let _ = fs::remove_file(&socket);
}

/// The guest of the tests, also for other modules.
pub(crate) fn guest() -> Guest<impl Dial + Send + Sync + 'static> {
    Guest::new(|_| UnixStream::connect(guest_socket()))
}

pub(crate) fn guest_socket() -> &'static Path {
    &GUEST
}

/// A directory with the user's repository, the place of the guest's workspace, and one for the import.
struct Setup {
    dir: PathBuf,
    repository: Repository,
    agent: Exec,
}

const BRANCH: &str = "moat/test";

/// Runs a shell script and returns what it prints.
fn sh(dir: &Path, script: &str) -> String {
    let mut command = Command::new("sh");
    command
        .args(["-ec", script])
        .current_dir(dir)
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    let output = command.output().expect("sh");
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
    assert!(output.status.success(), "{script}: {}", text(&output.stderr));
    text(&output.stdout)
}

impl Setup {
    /// The user's repository has two commits, another branch, a stash of secrets and a file that is not committed.
    fn new(name: &str) -> Self {
        Self::with(name, "git init -q -b main")
    }

    fn with(name: &str, init: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("moat-workspace-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["user", "guest", "import"] {
            fs::create_dir_all(dir.join(sub)).expect("mkdir");
        }
        sh(&dir.join("user"), init);
        sh(
            &dir.join("user"),
            r#"git config user.name "Jane Doe"; git config user.email jane@example.com
            echo one >file; git add .; git commit -qm one
            echo two >file; git commit -qam two
            git checkout -qb private; echo secret >secret; git add .; git commit -qm secret; git checkout -q main
            echo draft >draft"#,
        );
        let mut repository = Repository::open(&dir.join("user"), User::current().expect("user")).expect("open");
        repository.guest_dir = dir.join("guest").display().to_string();
        repository.guest_transfer = dir.join("transfer").display().to_string();
        let agent = Exec {
            user: format!("{}:{}", geteuid(), getegid()),
            env: [("HOME".to_owned(), dir.display().to_string())].into(),
            ..Exec::default()
        };
        Self { dir, repository, agent }
    }

    fn send(&self) {
        self.repository.send(&guest(), &self.agent, BRANCH).expect("send");
    }

    /// Runs a script as the agent.
    fn in_guest(&self, script: &str) -> String {
        sh(&self.dir.join("guest"), script)
    }

    fn user(&self, script: &str) -> String {
        sh(&self.dir.join("user"), script)
    }

    fn bundle(&self) -> PathBuf {
        self.dir.join("import/result.bundle")
    }

    fn collected(&self) -> Result<Collected> {
        let mut file = File::create(self.bundle()).expect("create");
        self.repository.collect(&guest(), &self.agent, &[], &mut file)
    }

    /// Collects, and nothing stays behind. Returns whether there is anything.
    fn collect(&self) -> Result<bool> {
        let collected = self.collected()?;
        assert_eq!(collected.left_behind, [""; 0]);
        Ok(collected.any)
    }

    fn import(&self) -> Result<Option<Imported>> {
        self.repository.import(&self.bundle(), &self.dir.join("import"), BRANCH)
    }

    /// The import has to fail and must not leave a branch.
    fn refused(&self) -> String {
        let err = self.import().expect_err("refused").to_string();
        assert_eq!(self.user("git for-each-ref refs/heads/moat"), "", "{err}");
        err
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The files of `--out`, from `tar` in the guest to a directory of the user's.
fn outputs(setup: &Setup, paths: &[&str], max: Option<u64>) -> Result<Unpacked> {
    let paths = paths.iter().map(|&path| path.to_owned()).collect();
    let wanted = Wanted::new(paths, Some(setup.dir.join("out")), max)?;
    let archive = setup.dir.join("output.tar");
    let _ = fs::remove_file(&archive);
    let fetched = output::fetch(&guest(), &setup.agent, &setup.repository.guest_dir, &wanted, &archive)?;
    let target = Target::for_now(&setup.dir, "4be1c0", &wanted)?;
    output::unpack(&fetched, &wanted, target)
}

#[test]
fn files_that_are_not_in_git_come_back_and_stay_out_of_the_branch() {
    let setup = Setup::new("output");
    setup.send();
    setup.in_guest(
        r#"mkdir -p dist/sub coverage/lib 'a b' tracked; echo '!dist' >.gitignore; echo built >dist/app; ln dist/app dist/sub/copy
        ln -s /etc/passwd dist/link; echo report >coverage/index.html; echo x >'a b/[x]*'; echo x >dist2
        git init -q coverage/lib; echo x >coverage/lib/x; echo secret >../secret; ln -s .. up
        echo one >tracked/file; git add tracked; git commit -qm tracked; echo two >tracked/file; echo new >tracked/new"#,
    );
    let paths = ["dist", "coverage", "a b", "tracked", "up/secret", "none"];
    let owned = paths.map(str::to_owned);
    let mut file = File::create(setup.bundle()).expect("create");
    let collected = setup.repository.collect(&guest(), &setup.agent, &owned, &mut file);
    assert_eq!(collected.expect("collect").left_behind, [""; 0]);
    setup.import().expect("import").expect("commits");
    // A link out of the workspace is a file like any other for Git.
    assert_eq!(
        setup.user("git diff --name-only main moat/test; git show moat/test:tracked/file"),
        ".gitignore\ndist2\ntracked/file\nup\ntwo"
    );

    let got = outputs(&setup, &paths, None).expect("outputs");
    assert_eq!(got.paths, ["dist", "coverage", "a b", "tracked"]);
    assert_eq!(
        got.missing,
        ["up/secret", "none"],
        "what is behind a link is not in the workspace"
    );
    assert_eq!((got.incomplete, got.has_pages, got.left_out), (None, true, 2));
    assert_eq!(
        sh(
            &setup.dir.join("out"),
            "find . -type f | LC_ALL=C sort; cat dist/sub/copy"
        ),
        "./a b/[x]*\n./coverage/index.html\n./coverage/lib/x\n./dist/app\n./dist/sub/copy\n./tracked/file\n\
         ./tracked/new\nbuilt"
    );
}

/// The usual case: what is built is in `.gitignore`. Nothing is lost, so nobody is told that something is.
#[test]
fn ignored_outputs_are_no_loss() {
    let setup = Setup::new("ignored");
    setup.send();
    setup.in_guest(
        "printf 'dist/\\ncov/*\\n' >.gitignore; mkdir -p dist/sub cov; echo x >dist/x; echo x >dist/sub/x; echo x >cov/x
        echo work >work",
    );
    let paths = ["dist", "dist/sub", "cov"].map(str::to_owned);
    let mut file = File::create(setup.bundle()).expect("create");
    let collected = setup.repository.collect(&guest(), &setup.agent, &paths, &mut file);
    assert_eq!(collected.expect("collect").left_behind, [""; 0]);
    setup.import().expect("import").expect("commits");
    assert_eq!(setup.user("git diff --name-only main moat/test"), ".gitignore\nwork");
}

/// `tar` packs a link and not what is behind it. So a path below one is packed for itself, but no other one twice.
#[test]
fn a_path_in_another_one_comes_back_once() {
    let setup = Setup::new("nested");
    setup.send();
    setup.in_guest(
        "mkdir -p build/sub real/in; echo 1 >build/app; ln -s build dist; echo 2 >real/in/x; ln -s in real/link",
    );
    let paths = ["dist", "dist/app", "real/in/x", "real/in", "real", "real/link/x"];
    let got = outputs(&setup, &paths, None).expect("outputs");
    assert_eq!(got.missing, [""; 0], "{got:?}");
    // The two links themselves.
    assert_eq!((got.files, got.left_out), (3, 2), "{got:?}");
    assert_eq!(
        sh(&setup.dir.join("out"), "find . -type f | LC_ALL=C sort"),
        "./dist/app\n./real/in/x\n./real/link/x"
    );
}

/// Such a clone lacks the content of old files until somebody needs it, also with another object format.
#[test]
fn a_partial_clone_can_start_from_another_commit() {
    for format in ["sha1", "sha256"] {
        let mut setup = Setup::with(
            &format!("partial-{format}"),
            &format!("git init -q -b main --object-format={format}"),
        );
        setup.user("git config uploadpack.allowFilter true; git config uploadpack.allowAnySHA1InWant true");
        sh(
            &setup.dir,
            "git clone -q --filter=blob:none \"file://$PWD/user\" partial",
        );
        let user = User::current().expect("user");
        let mut repository = Repository::open_at(&setup.dir.join("partial"), user, Some("main")).expect("open");
        repository.guest_dir.clone_from(&setup.repository.guest_dir);
        repository.guest_transfer.clone_from(&setup.repository.guest_transfer);
        setup.repository = repository;
        setup.send();
        assert_eq!(
            setup.in_guest("git show HEAD~:file; cat file; git fsck 2>&1"),
            "one\ntwo",
            "{format}"
        );
    }
}

/// Git refuses to add anything if it does not like one of the paths. The work must come back all the same.
#[test]
fn paths_that_git_refuses_do_not_cost_the_work() {
    let setup = Setup::new("refused-paths");
    setup.send();
    setup.in_guest(
        "git init -q sub; cd sub; git -c user.name=a -c user.email=a@b commit -q --allow-empty -m sub; cd ..
        git config -f .gitmodules submodule.sub.path sub; git config -f .gitmodules submodule.sub.url /nowhere
        git add .gitmodules sub 2>/dev/null; git commit -qm sub
        mkdir dist sub/dist real; echo x >dist/x; echo x >sub/dist/x; ln -s real link; echo x >real/x; echo work >work",
    );
    let paths = ["sub/dist", "link/x", "dist", "-x", ":(top)", "*"].map(str::to_owned);
    let mut file = File::create(setup.bundle()).expect("create");
    let collected = setup
        .repository
        .collect(&guest(), &setup.agent, &paths, &mut file)
        .expect("collect");
    let lost = |note: &String| note.contains("uncommitted");
    assert!(!collected.left_behind.iter().any(lost), "{collected:?}");
    setup.import().expect("import").expect("commits");
    assert_eq!(
        setup.user("git show moat/test:work; git ls-tree --name-only moat/test"),
        "work\n.gitmodules\nfile\nlink\nreal\nsub\nwork"
    );
}

#[test]
fn a_guest_that_sends_too_much_or_has_no_tar_leaves_nothing() {
    let mut setup = Setup::new("endless");
    setup.send();
    // The attacker's own, before the real one in PATH.
    let tar = |script: &str| {
        setup.in_guest(&format!(
            "mkdir -p ../bin dist; printf '%s\\n' '#!/bin/sh' '{script}' >../bin/tar; chmod 755 ../bin/tar"
        ));
    };
    let bin = setup.dir.join("bin").display().to_string();
    tar("exec cat /dev/zero");
    setup
        .agent
        .env
        .insert("PATH".to_owned(), format!("{bin}:/usr/bin:/bin"));
    let err = outputs(&setup, &["dist"], Some(1000)).expect_err("endless").to_string();
    assert!(err.contains("more than 1 kB"), "{err}");
    assert!(!setup.dir.join("out").exists() && !setup.dir.join("output.tar").exists());

    setup.in_guest(r#"printf '%s\n' '#!/bin/sh' 'printf "\033[2Jtar: dist/x: no\nmore\n" >&2; exit 2' >../bin/tar"#);
    let got = outputs(&setup, &["dist"], None).expect("nothing");
    let why = got.incomplete.expect("a reason");
    assert!(why.ends_with(r"exit code 2: \u{1b}[2Jtar: dist/x: no"), "{why}");
    assert_eq!(got.missing, ["dist"]);

    setup.in_guest("rm ../bin/tar; for tool in sh dirname; do ln -s \"$(command -v $tool)\" ../bin; done");
    setup.agent.env.insert("PATH".to_owned(), bin);
    let err = outputs(&setup, &["dist"], None).expect_err("no tar").to_string();
    assert!(err.contains("there is no tar"), "{err}");
}

/// The clean build of a branch: exactly this commit, although the user has another one checked out.
#[test]
fn a_session_can_start_from_another_commit() {
    let mut setup = Setup::new("rev");
    let open = |rev: &str| {
        let user = User::current().expect("user");
        Repository::open_at(&setup.dir.join("user"), user, Some(rev))
    };
    for rev in ["none", "", "--all", "HEAD:file", "main\n"] {
        let err = open(rev).expect_err(rev).to_string();
        assert!(err.contains("no such commit"), "{err}");
    }
    let mut repository = open("private").expect("open");
    repository.guest_dir.clone_from(&setup.repository.guest_dir);
    repository.guest_transfer.clone_from(&setup.repository.guest_transfer);
    setup.repository = repository;
    let refs = "git for-each-ref; git status --porcelain; git rev-parse HEAD";
    let before = setup.user(refs);
    // It counts what the name stood for when it was looked up. No name leads to that commit any more.
    let commit = setup.user("git rev-parse private");
    setup.user("git branch -qf private main");
    setup.send();
    setup.user(&format!("git branch -qf private {commit}"));
    assert_eq!(setup.user(refs), before);
    assert_eq!(
        setup.in_guest("git rev-parse HEAD; git branch --format='%(refname:short)'; ls"),
        format!("{commit}\n{BRANCH}\nfile\nsecret")
    );
    assert!(!setup.collect().expect("nothing new"));

    setup.in_guest("echo more >more");
    assert!(setup.collect().expect("collect"));
    let imported = setup.import().expect("import").expect("commits");
    assert_eq!((imported.commits, imported.base), (1, commit));
}

/// The agent goes on meanwhile, so nothing in its workspace may change.
#[test]
fn commits_come_back_while_the_agent_works() {
    let setup = Setup::new("so-far");
    setup.send();
    let pull = || {
        let mut file = File::create(setup.bundle()).expect("create");
        let repository = &setup.repository;
        let collected = repository
            .collect_so_far(&guest(), &setup.agent, &mut file)
            .expect("collect");
        let _ = fs::remove_dir_all(setup.dir.join("import/quarantine"));
        let imported = collected.any.then(|| setup.import().expect("import").expect("commits"));
        (imported, collected.left_behind)
    };
    // Left behind by a pull that was killed.
    setup.in_guest("touch -t 202001010000 ../transfer/so-far-1.bundle");
    assert_eq!(pull(), (None, Vec::new()));

    setup.in_guest(
        "echo three >file; git commit -qam three; echo four >file; echo new >new; git add new; touch .git/x.lock",
    );
    let before = setup.in_guest("git status --porcelain; git rev-parse HEAD; ls .git");
    let (imported, notes) = pull();
    let imported = imported.expect("commits");
    assert_eq!(
        (imported.branch.as_str(), imported.commits, imported.unchanged),
        (BRANCH, 1, false)
    );
    assert!(notes[0].contains("not committed yet"), "{notes:?}");
    assert_eq!(setup.user("git show moat/test:file"), "three");
    assert_eq!(
        setup.in_guest("git status --porcelain; git rev-parse HEAD; ls .git"),
        before
    );
    assert_eq!(sh(&setup.dir.join("transfer"), "ls"), "", "nothing is left there");

    // One that is interrupted before Git writes something.
    setup.repository.abandon_so_far(&guest(), &setup.agent);
    let mut file = File::create(setup.bundle()).expect("create");
    let interrupted = setup.repository.collect_so_far(&guest(), &setup.agent, &mut file);
    assert!(interrupted.is_err(), "{interrupted:?}");
    assert_eq!(sh(&setup.dir.join("transfer"), "find . -type f"), "");
    setup.in_guest("rmdir ../transfer/*.lock");

    // Nothing new, then something more. The end of the session brings the rest onto the same branch.
    assert!(pull().0.expect("commits").unchanged);
    setup.in_guest("git commit -qam four");
    assert_eq!(pull().0.expect("commits").commits, 2);
    setup.in_guest("echo five >file");
    assert!(setup.collect().expect("collect"));
    let _ = fs::remove_dir_all(setup.dir.join("import/quarantine"));
    let imported = setup.import().expect("import").expect("commits");
    assert_eq!((imported.branch.as_str(), imported.commits), (BRANCH, 3));
    assert_eq!(
        setup.user("git show moat/test:file; git show moat/test:new"),
        "five\nnew"
    );
}

/// What the user has already is never lost: not when the agent rewrites its commits, and not when the user works there.
#[test]
fn a_branch_that_cannot_move_forward_stays_and_another_one_is_made() {
    let setup = Setup::new("names");
    setup.send();
    let import = |script: &str| {
        setup.in_guest(script);
        assert!(setup.collect().expect("collect"));
        let _ = fs::remove_dir_all(setup.dir.join("import/quarantine"));
        setup.import().expect("import").expect("commits").branch
    };
    assert_eq!(import("echo a >file; git commit -qam first"), "moat/test");
    assert_eq!(import("git commit -q --amend -m rewritten"), "moat/test-2");
    assert_eq!(import("echo b >file; git commit -qam more"), "moat/test-2");
    assert_eq!(setup.user("git log -1 --format=%s moat/test"), "first");
    assert_eq!(setup.user("git log -1 --format=%s moat/test-2"), "more");
    setup.user("git checkout -qf moat/test-2");
    assert_eq!(import("echo c >file; git commit -qam last"), "moat/test-3");
    assert_eq!(
        setup.user("git log -1 --format=%s; git status --porcelain --untracked-files=no"),
        "more"
    );
    // Also in a second worktree.
    setup.user("git worktree add -q ../tree moat/test-3");
    assert_eq!(import("echo d >file; git commit -qam end"), "moat/test-4");
}

/// A log that is gone makes the name of its session free again, but the branch can still be there. The next session would
/// move it on if it starts from it, so it does not get the name.
#[test]
fn the_name_of_an_older_branch_is_not_free() {
    let setup = Setup::new("reuse");
    let taken = |name: &str| setup.repository.has_result_of(name).expect("Git");
    setup.user("git branch moat/00000a private; git branch moat/00000b-2 private; git branch moat/00000cd private");
    setup.user(
        "git branch moat/fix-it-00000e private; git branch moat/fix-00000f-2 private; git branch moat/x00000d private",
    );
    for (name, want) in [
        ("00000a", true),
        ("00000b", true),
        ("00000c", false),
        ("00000d", false),
        ("00000e", true),
        ("00000f", true),
    ] {
        assert_eq!(taken(name), want, "{name}");
    }
    setup.user("git pack-refs --all");
    assert!(taken("00000a") && taken("00000b") && !taken("00000c"));
    fs::remove_dir_all(setup.dir.join("user/.git")).expect("remove");
    setup.repository.has_result_of("00000c").expect_err("nobody knows");
}

#[test]
fn a_session_goes_in_and_comes_back_as_a_branch() {
    for (name, init) in [
        ("sha1", "git init -q -b main"),
        ("sha256", "git init -q -b main --object-format=sha256"),
    ] {
        let setup = Setup::with(name, init);
        assert!(setup.repository.dirty);
        setup.send();
        assert_eq!(setup.in_guest("git branch --show-current; cat file"), "moat/test\ntwo");
        assert_eq!(setup.in_guest("git log --format=%s"), "two\none");
        // What is not in HEAD's history stays here.
        assert_eq!(setup.in_guest("ls; git branch --list 'p*'; git remote"), "file");

        setup.in_guest("echo three >file; git commit -qam three; echo four >new");
        let before = setup.user("git status --porcelain; git rev-parse HEAD main private");
        assert!(setup.collect().expect("collect"));
        let imported = setup.import().expect("import").expect("something new");
        assert_eq!((imported.branch.as_str(), imported.commits), (BRANCH, 2));
        assert_eq!(setup.user("git rev-parse moat/test"), imported.commit);
        assert_eq!(
            setup.user("git log --format='%s|%an' main..moat/test"),
            "Uncommitted changes at the end of the Moat session|Jane Doe\nthree|Jane Doe"
        );
        assert_eq!(setup.user("git show moat/test:new"), "four");
        setup.user("git fsck --strict");
        // Nothing else has changed.
        assert_eq!(
            setup.user("git status --porcelain; git rev-parse HEAD main private"),
            before
        );
        assert_eq!(setup.user("git remote; ls .git/FETCH_HEAD 2>/dev/null || true"), "");
    }
}

#[test]
fn nothing_new_is_no_branch() {
    let setup = Setup::new("nothing");
    setup.send();
    assert!(!setup.collect().expect("collect"));
    // Going back is nothing new either.
    setup.in_guest("git reset -q --hard HEAD~1");
    assert!(!setup.collect().expect("collect"));
}

#[test]
fn work_survives_a_mess() {
    let setup = Setup::new("mess");
    setup.send();
    // On another branch, in the middle of a merge with a conflict, locked, and with hooks that refuse everything.
    setup.in_guest(
        r#"git checkout -qb other; echo a >file; git commit -qam a
        git checkout -q moat/test; echo b >file; git commit -qam b; git checkout -q other
        git merge -q moat/test || true
        printf '#!/bin/sh\nexit 1\n' >.git/hooks/pre-commit; cp .git/hooks/pre-commit .git/hooks/commit-msg
        chmod +x .git/hooks/*; touch .git/index.lock"#,
    );
    assert!(setup.collect().expect("collect"));
    let imported = setup.import().expect("import").expect("something new");
    assert_eq!(imported.commits, 3);
}

#[test]
fn commits_come_back_even_if_the_rest_does_not() {
    // The last commit fails, because a file cannot be added.
    let setup = Setup::new("filter");
    setup.send();
    setup.in_guest(
        "echo three >file; git commit -qam three
        git config filter.broken.clean false; git config filter.broken.required true
        echo '*.x filter=broken' >.git/info/attributes; echo x >a.x",
    );
    let collected = setup.collected().expect("collect");
    assert!(collected.any);
    assert!(
        matches!(&collected.left_behind[..], [what] if what.contains("uncommitted") && what.contains("a.x")),
        "{:?}",
        collected.left_behind
    );
    assert_eq!(setup.import().expect("import").expect("new").commits, 1);
    assert_eq!(setup.user("git show moat/test:file"), "three");

    // The last commit makes the result too large.
    let mut setup = Setup::new("large");
    setup.repository.max_result = 100_000;
    setup.send();
    setup.in_guest("echo three >file; git commit -qam three; head -c 200000 /dev/urandom >build");
    let collected = setup.collected().expect("collect");
    assert!(collected.any);
    assert!(collected.left_behind[0].contains("larger than 100000 bytes"));
    assert_eq!(setup.import().expect("import").expect("new").commits, 1);

    // There is nothing else that could come back. The user still hears about it.
    let mut setup = Setup::new("only-large");
    setup.repository.max_result = 100_000;
    setup.send();
    setup.in_guest("head -c 200000 /dev/urandom >build");
    let collected = setup.collected().expect("collect");
    assert!(!collected.any && collected.left_behind.len() == 1, "{collected:?}");

    // The commits themselves are too large.
    setup.in_guest("git add build; git commit -qm build");
    let err = setup.collected().expect_err("too large").to_string();
    assert!(err.contains("larger than 100000 bytes"), "{err}");
}

#[test]
fn locks_of_a_git_that_was_killed_do_not_matter() {
    let setup = Setup::new("locks");
    setup.send();
    setup.in_guest("echo x >x; touch .git/index.lock .git/HEAD.lock .git/refs/heads/moat/test.lock .git/config.lock");
    assert!(setup.collect().expect("collect"));
    assert_eq!(setup.import().expect("import").expect("new").commits, 1);
}

/// Git would take over only a link to them.
#[test]
fn repositories_in_the_repository_come_back_as_files() {
    let setup = Setup::new("nested");
    setup.send();
    setup.in_guest(
        r#"git() { command git -c user.name=x -c user.email=x@example.com -c protocol.file.allow=always "$@"; }
        for dir in linked new unborn "with space*" ignored/x; do
          mkdir -p "$dir"; git -C "$dir" init -q; echo "in $dir" >"$dir/file"
        done
        for dir in linked new "with space*" ignored/x; do git -C "$dir" add .; git -C "$dir" commit -qm in; done
        echo /ignored >.gitignore; mkdir new/deep; git -C new/deep init -q; echo deep >new/deep/file
        git add linked .gitignore 2>/dev/null; git commit -qm 'with a link'
        git submodule --quiet add "$PWD/../user/.git" module 2>/dev/null; git commit -qm module
        git worktree add -q tree -b other; git worktree add -q 'tree[2]' -b another; echo x >'tree[2]/x'"#,
    );
    let mut collected = setup.collected().expect("collect");
    collected.left_behind.sort();
    let names = ["linked", "new", "new/deep", "unborn", "with space*"];
    let mut want: Vec<_> = names
        .map(|name| format!("{name} was a Git repository of its own: its files are on the branch, its history is not"))
        .into();
    want.push("the worktree tree[2] had changes that did not come back".to_owned());
    want.sort();
    assert_eq!(collected.left_behind, want);
    setup.import().expect("import").expect("something new");
    assert_eq!(
        setup.user("git ls-tree -r --format='%(objecttype) %(path)' moat/test"),
        "blob .gitignore\nblob .gitmodules\nblob file\nblob linked/file\ncommit module\nblob new/deep/file\n\
         blob new/file\nblob unborn/file\nblob with space*/file"
    );

    setup.in_guest("echo changed >module/file");
    assert_eq!(
        setup.collected().expect("collect").left_behind[0],
        "the submodule module had changes that did not come back"
    );
}

/// With this setting Git does not find a bare repository by itself, and the quarantine is one.
#[test]
fn a_strict_configuration_of_the_user_does_not_refuse_the_result() {
    let mut setup = Setup::new("strict");
    fs::write(setup.dir.join(".gitconfig"), "[safe]\n\tbareRepository = explicit\n").expect("write");
    setup.repository.user = setup.repository.user.clone().with_home(&setup.dir);
    setup.send();
    setup.in_guest("echo x >x");
    assert!(setup.collect().expect("collect"));
    assert_eq!(setup.import().expect("import").expect("new").commits, 1);
}

#[test]
fn repositories_that_cannot_be_used_say_why() {
    let setup = Setup::new("unusable");
    let open = |dir: &str| {
        Repository::open(&setup.dir.join(dir), User::current().expect("user"))
            .expect_err("unusable")
            .to_string()
    };
    assert!(open("guest").contains("Git repository"));
    setup.in_guest("git init -q");
    assert!(open("guest").contains("no commit"));
    setup.user("git branch moat");
    assert!(open("user").contains("a branch called moat"));
    sh(
        &setup.dir,
        "git clone -q --depth 1 file://$PWD/user shallow; git clone -q --bare user bare",
    );
    assert!(open("shallow").contains("unshallow"));
    assert!(open("bare").contains("Git repository"));
}

#[test]
fn works_from_a_subdirectory_and_a_worktree() {
    let setup = Setup::new("worktree");
    setup.user("git worktree add -q ../tree -b feature; mkdir ../tree/sub");
    let mut repository =
        Repository::open(&setup.dir.join("tree/sub"), User::current().expect("user")).expect("open the worktree");
    repository.guest_dir = setup.repository.guest_dir.clone();
    repository.guest_transfer = setup.repository.guest_transfer.clone();
    let setup = Setup {
        dir: setup.dir.clone(),
        agent: setup.agent.clone(),
        repository,
    };
    setup.send();
    setup.in_guest("echo x >x; git add x; git commit -qm x");
    assert!(setup.collect().expect("collect"));
    assert_eq!(setup.import().expect("import").expect("new").commits, 1);
}

#[test]
fn the_policy_file_is_not_followed() {
    let setup = Setup::new("policy");
    assert_eq!(setup.repository.policy_file().expect("none"), None);
    setup.user("ln -s /etc/passwd moat.toml");
    assert!(setup.repository.policy_file().is_err());
    setup.user("rm moat.toml; mkfifo moat.toml");
    assert!(setup.repository.policy_file().is_err());
    setup.user("rm moat.toml; echo '[network]' >moat.toml");
    assert_eq!(
        setup.repository.policy_file().expect("text").as_deref(),
        Some("[network]\n")
    );
}

/// Whether the guest can run it shows before there is one.
#[test]
fn a_setup_script_is_an_executable_file_of_the_last_commit() {
    let setup = Setup::new("script");
    setup.user(
        r#"mkdir scripts; for f in ok 'with space' -x '*' text; do echo true >"scripts/$f"; done
        cp scripts/ok -- "-x"; chmod +x scripts/ok 'scripts/with space' scripts/-x scripts/'*' ./-x; ln -s ok scripts/link
        git add .; git reset -q draft; git commit -qm scripts; echo true >scripts/new; chmod +x scripts/new"#,
    );
    let user = User::current().expect("user");
    let repository = Repository::open(&setup.dir.join("user/scripts"), user).expect("open");
    for path in ["scripts/ok", "scripts/with space", "scripts/-x", "-x", "scripts/*"] {
        repository.check_script(path).expect(path);
    }
    for (path, why) in [
        ("scripts/text", "is not executable: git add --chmod=+x"),
        ("scripts/new", "is not in the last commit"),
        ("scripts/o*", "is not in the last commit"),
        ("ok", "is not in the last commit"),
        ("scripts", "is not an ordinary file"),
        ("scripts/link", "is not an ordinary file"),
    ] {
        let err = repository.check_script(path).expect_err(path).to_string();
        assert!(err.contains(why), "{path}: {err}");
    }
}

// From here on the guest is hostile.

#[test]
fn hooks_and_settings_of_the_guest_never_run_here() {
    let setup = Setup::new("hooks");
    setup.send();
    let trap = setup.dir.join("trap");
    let hook = format!("#!/bin/sh\ntouch {}\n", trap.display());
    // In the guest's repository, in the commit, and as the user's own hook on the host, which must not run either.
    setup.in_guest(&format!(
        "printf '%s' '{hook}' >hook; chmod +x hook; mkdir -p .githooks; cp hook .githooks/post-checkout
        echo '* filter=evil diff=evil' >.gitattributes
        git add .; git commit -qm hooks
        git config core.fsmonitor \"$PWD/hook\"; git config core.hooksPath .githooks"
    ));
    let own = setup.dir.join("user/.git/hooks/reference-transaction");
    fs::create_dir_all(own.parent().expect("hooks")).expect("mkdir");
    fs::write(&own, &hook).expect("write");
    fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).expect("chmod");

    // The guest's own Git runs its fsmonitor, in the guest.
    assert!(setup.collect().expect("collect"));
    let _ = fs::remove_file(&trap);
    setup.import().expect("import").expect("something new");
    assert!(!trap.exists(), "something from the guest has run on the host");
}

#[test]
fn trees_that_would_write_into_git_directories_are_refused() {
    let setup = Setup::new("dotgit");
    setup.send();
    // git add refuses this, so the attacker writes the tree by hand.
    setup.in_guest(
        r#"blob=$(echo evil | git hash-object -w --stdin)
        sub=$(printf '100755 blob %s\tpost-checkout\n' "$blob" | git mktree)
        tree=$(printf '040000 tree %s\t.GIT\n' "$sub" | git mktree)
        git update-ref HEAD "$(git commit-tree -p HEAD -m evil "$tree")"
        git bundle create -q ../import/result.bundle HEAD ^HEAD~1"#,
    );
    let err = setup.refused();
    assert!(err.contains("hasDotgit"), "{err}");
}

#[test]
fn modules_that_run_commands_are_refused() {
    let setup = Setup::new("modules");
    setup.send();
    setup.in_guest(
        r#"printf '[submodule "x"]\n\tpath = x\n\turl = --upload-pack=evil\n' >.gitmodules
        git add .; git commit -qm evil; git bundle create -q ../import/result.bundle HEAD ^HEAD~1"#,
    );
    let err = setup.refused();
    assert!(err.contains("gitmodules"), "{err}");
}

#[test]
fn bundles_that_are_none_or_incomplete_are_refused() {
    let setup = Setup::new("broken");
    setup.send();
    let try_with = |script: &str| {
        let _ = fs::remove_dir_all(setup.dir.join("import/quarantine"));
        setup.in_guest(script);
        setup.refused()
    };
    for script in [
        ": >../import/result.bundle",
        "echo garbage >../import/result.bundle",
        "printf '# v2 git bundle\\n0000000000000000000000000000000000000000 HEAD\\n\\n' >../import/result.bundle",
        // Commits the user does not have.
        "echo a >a; git add a; git commit -qm a; echo b >b; git add b; git commit -qm b
         git bundle create -q ../import/result.bundle HEAD ^HEAD~1",
        // No HEAD in it, and one that is no commit.
        "git bundle create -q ../import/result.bundle moat/test ^HEAD~1",
        "git tag -am t t; printf '# v2 git bundle\\n%s HEAD\\n\\n' $(git rev-parse t) >../import/result.bundle
         git rev-parse t t^{commit} | git pack-objects --stdout -q >>../import/result.bundle",
        // A pack with its end missing.
        "git bundle create -q ../b HEAD ^HEAD~1; head -c 200 ../b >../import/result.bundle",
    ] {
        try_with(script);
    }
}

#[test]
fn an_object_that_unpacks_to_gigabytes_does_not_take_the_memory() {
    let setup = Setup::new("bomb");
    setup.send();
    // The import may use this much and no more, however large the object says it is.
    setup.in_guest(
        r#"head -c 300000000 /dev/zero >zero; git add zero; git commit -qm bomb
        git bundle create -q ../import/result.bundle HEAD ^HEAD~1"#,
    );
    assert!(fs::metadata(setup.bundle()).expect("bundle").len() < 1 << 20);
    let limited = |kib: &str| {
        let mut command = Command::new("sh");
        command
            .args(["-c", "ulimit -v $0; exec git \"$@\"", kib, "-C"])
            .arg(setup.dir.join("user"));
        for setting in SAFE {
            command.args(["-c", setting]);
        }
        command
            .args(["bundle", "unbundle"])
            .arg(setup.bundle())
            .stdout(Stdio::null());
        command.status().expect("git").success()
    };
    assert!(limited("250000"), "a large object is read in pieces");
}

#[test]
fn what_the_guest_says_cannot_drive_the_terminal() {
    let setup = Setup::new("message");
    setup.send();
    setup.in_guest(r#"rm -rf .git; printf '\033]52;c;AAAA\007' >.git"#);
    let err = setup.collect().expect_err("no repository").to_string();
    assert!(!err.contains('\x1b'), "{err:?}");
}

#[test]
fn an_approved_rule_goes_to_the_end_of_the_users_policy() {
    let dir = std::env::temp_dir().join(format!("moat-add-rule-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("a directory");
    let rule = |host: &str| Rule::allowing(&moatvm_policy::HostName::parse(host).expect("a host"), true);
    let policy = dir.join(policy_file::POLICY);

    // The first rule makes the file.
    add_rule(&dir, &rule("docs.rs"), "first").expect("add");
    let one = fs::read_to_string(&policy).expect("read");
    assert!(one.contains("# first\n") && one.contains("\"docs.rs\""), "{one}");
    add_rule(&dir, &rule("example.com"), "second").expect("add");
    let two = fs::read_to_string(&policy).expect("read");
    assert!(two.starts_with(&one) && two.contains("\"example.com\""), "{two}");

    // What Moat does not understand stays as it is, also if it was changed during the session.
    fs::write(&policy, "[network]\nmode = \"maybe\"\n").expect("write");
    add_rule(&dir, &rule("docs.rs"), "third").expect_err("no policy");
    assert_eq!(
        fs::read_to_string(&policy).expect("read"),
        "[network]\nmode = \"maybe\"\n"
    );

    // Nothing is written through a link.
    let other = dir.join("other");
    fs::write(&other, &one).expect("write");
    fs::remove_file(&policy).expect("remove");
    std::os::unix::fs::symlink(&other, &policy).expect("link");
    add_rule(&dir, &rule("example.com"), "fourth").expect_err("a link");
    assert_eq!(fs::read_to_string(&other).expect("read"), one);
    fs::remove_dir_all(&dir).expect("remove");
}

#[test]
fn defaults_leave_the_files_of_the_image_alone() {
    let setup = Setup::new("defaults");
    let (new, old) = (setup.dir.join("a b/new"), setup.dir.join("old"));
    fs::write(&old, "of the image").expect("write");
    for path in [&new, &old] {
        super::write_default(&guest(), &setup.agent, path.to_str().expect("UTF-8"), "100%s\n").expect("write_default");
    }
    assert_eq!(fs::read_to_string(&new).expect("read"), "100%s\n");
    assert_eq!(fs::read_to_string(&old).expect("read"), "of the image");
}
