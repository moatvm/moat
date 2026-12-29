//! Archives that an attacker could send. The way through a guest is in `workspace/tests.rs`.

use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;

/// A state directory, which goes with the test.
struct State(PathBuf);

impl State {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("moat-output-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        state::prepare(&dir).expect("prepare");
        Self(dir.canonicalize().expect("path"))
    }

    fn outputs(&self) -> PathBuf {
        self.0.join("outputs")
    }

    /// Unpacks an archive as at the end of the session `4be1c0`.
    fn unpack(&self, archive: &[u8], wanted: &Wanted) -> Result<Unpacked> {
        let file = self.0.join("archive");
        fs::write(&file, archive).expect("write");
        let fetched = Fetched {
            archive: file,
            incomplete: None,
        };
        let (target, moved) = Target::for_end(&self.0, "4be1c0", wanted).expect("target");
        assert_eq!(moved, None);
        unpack(&fetched, wanted, target)
    }

    /// The names of everything in a directory, sorted.
    fn names(&self, dir: &str) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(self.0.join(dir))
            .expect("read")
            .map(|entry| entry.expect("entry").file_name().into_string().expect("UTF-8"))
            .collect();
        names.sort();
        names
    }
}

impl Drop for State {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wanted(paths: &[&str]) -> Wanted {
    let paths = paths.iter().map(|&path| path.to_owned()).collect();
    Wanted::new(paths, None, None).expect("paths")
}

/// An entry: a header, whose type is a letter, and the content.
fn entry(kind: u8, name: &[u8], link: &str, content: &[u8]) -> Vec<u8> {
    if name.len() > 100 {
        return [entry(b'L', b"long", "", name), entry(kind, b"cut", link, content)].concat();
    }
    let mut header = [0; 512];
    header[..name.len()].copy_from_slice(name);
    // Setuid, and for everybody.
    header[100..107].copy_from_slice(b"0004777");
    header[108..115].copy_from_slice(b"0000000");
    header[116..123].copy_from_slice(b"0000000");
    header[124..135].copy_from_slice(format!("{:011o}", content.len()).as_bytes());
    header[156] = kind;
    header[157..157 + link.len()].copy_from_slice(link.as_bytes());
    header[257..265].copy_from_slice(b"ustar\x0000");
    header[329..336].copy_from_slice(b"0000001");
    header[337..344].copy_from_slice(b"0000003");
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut out = [&header[..], content].concat();
    out.resize(out.len().next_multiple_of(512), 0);
    out
}

fn file(name: &str, content: &str) -> Vec<u8> {
    entry(b'0', name.as_bytes(), "", content.as_bytes())
}

#[test]
fn files_come_back_as_plain_files_of_the_user() {
    let state = State::new("plain");
    let archive = [
        entry(b'5', b"./dist/", "", b""),
        file("./dist/app", "program"),
        file("./dist/a/b/c", "deep"),
        // As Cargo makes its programs.
        entry(b'1', b"./dist/copy", "./dist/app", b""),
        file("./report.HTML", "<script>"),
    ]
    .concat();
    let wanted = wanted(&["dist", "report.HTML", "none", "dist", "dist/a"]);
    let got = state.unpack(&archive, &wanted).expect("unpack");
    let dir = state.outputs().join("4be1c0");
    let want = Unpacked {
        dir: Some(dir.clone()),
        files: 4,
        bytes: 26,
        paths: ["dist", "report.HTML", "dist/a"].map(str::to_owned).to_vec(),
        missing: vec!["none".to_owned()],
        has_pages: true,
        ..Unpacked::default()
    };
    // Nothing in it is `dist/a` alone, but there is something below.
    assert_eq!(got, want);
    let mode = |path: &str| fs::symlink_metadata(dir.join(path)).expect(path).mode() & 0o7777;
    for (path, want) in [
        ("", 0o700),
        ("dist/a/b", 0o700),
        ("dist/app", 0o600),
        ("dist/copy", 0o600),
    ] {
        assert_eq!(mode(path), want, "{path}");
    }
    let read = |path: &str| fs::read_to_string(dir.join(path)).expect(path);
    assert_eq!(
        (read("dist/copy"), read("dist/a/b/c")),
        ("program".into(), "deep".into())
    );
    fs::write(dir.join("dist/copy"), "changed").expect("write");
    assert_eq!(read("dist/app"), "program", "a copy, not a link");
    assert_eq!(state.names("outputs"), ["4be1c0"]);
}

#[test]
fn what_could_do_harm_is_left_out() {
    let state = State::new("harm");
    let outside = state.0.join("outside");
    fs::write(&outside, "mine").expect("write");
    let absolute = outside.display().to_string();
    let long = format!("out/{}", "x/".repeat(600));
    #[rustfmt::skip]
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (file("out/../../../outside", "evil"), "not in the workspace"),
        (file("../out/x", "evil"), "not in the workspace"),
        (file(&absolute, "evil"), "not in the workspace"),
        (file("", "evil"), "not in the workspace"),
        (file("other", "evil"), "nobody has asked for it"),
        (file("outer/x", "evil"), "nobody has asked for it"),
        (entry(b'2', b"out/link", "../../../outside", b""), "a symbolic link"),
        // Nothing is there that this could go through.
        (entry(b'1', b"out/hard", "../../outside", b""), "a hard link"),
        (entry(b'1', b"out/hard", &absolute, b""), "a hard link"),
        (entry(b'1', b"out/hard", "out/link", b""), "a hard link"),
        (entry(b'1', b"out/hard", "out/.git/config", b""), "a hard link"),
        (entry(b'3', b"out/device", "", b""), "not an ordinary file"),
        (entry(b'4', b"out/disk", "", b""), "not an ordinary file"),
        (entry(b'6', b"out/pipe", "", b""), "not an ordinary file"),
        (file("out/first", "evil"), "something with this name"),
        (entry(b'1', b"out/first", "out/second", b""), "something with this name"),
        (file("out/first/x", "evil"), "something with this name"),
        (entry(b'5', b"out/first", "", b""), "something with this name"),
        (file("out", "evil"), "something with this name"),
        (file("out/a\x1b[2J", "evil"), "control characters"),
        (file("out/a\nmoat: b", "evil"), "control characters"),
        (file("out/a\u{202e}b", "evil"), "control characters"),
        (entry(b'0', b"out/\xff", "", b"evil"), "not UTF-8"),
        (file(&long, "evil"), "too long"),
        (file(&format!("out/{}", "y".repeat(300)), "evil"), "does not take the name"),
        (file("out/.git/config", "evil"), "a repository"),
        (file("out/a/.git", "evil"), "a repository"),
        (entry(b'5', b"out/.GIT", "", b""), "a repository"),
        (file("out/.g\u{200d}it/config", "evil"), "a repository"),
        (file("out/.g\u{ad}it/config", "evil"), "a repository"),
        (file("out/.git. ./config", "evil"), "a repository"),
        (file("out/.git::$INDEX_ALLOCATION/config", "evil"), "a repository"),
        (file("out/GIT~1/config", "evil"), "a repository"),
        (file("out/.hg/hgrc", "evil"), "a repository"),
        (file("out/.jj/repo", "evil"), "a repository"),
        (file("out/bare/HEAD", "evil"), "for a repository"),
        (file("out/head", "evil"), "for a repository"),
        (entry(b'1', b"out/bare/HEAD", "out/first", b""), "for a repository"),
    ];
    for (number, (evil, why)) in cases.into_iter().enumerate() {
        let start = [
            entry(b'5', b"out/", "", b""),
            file("out/first", "1"),
            file("out/second", "2"),
        ];
        let end = file("out/last", "3");
        let archive = [start.concat(), evil, end].concat();
        let got = state.unpack(&archive, &wanted(&["out"])).expect("unpack");
        assert_eq!((got.files, got.left_out), (3, 1), "{number}: {got:?}");
        assert!(got.notes[0].contains(why), "{number}: {got:?}");
        assert!(!got.notes[0].contains(char::is_control), "{number}: {got:?}");
        let mut names = state.names("outputs/4be1c0/out");
        names.retain(|name| name != "bare" && name != "a");
        assert_eq!(names, ["first", "last", "second"], "{number}");
        for (name, content) in [("first", "1"), ("second", "2"), ("last", "3")] {
            let path = state.outputs().join("4be1c0/out").join(name);
            assert_eq!(fs::read_to_string(path).expect("read"), content, "{number}");
        }
        assert_eq!(fs::read_to_string(&outside).expect("read"), "mine");
        assert_eq!(state.names("outputs"), ["4be1c0"]);
        fs::remove_dir_all(state.outputs().join("4be1c0")).expect("remove");
    }
    // These only look like that.
    let good = [
        "out/.gitignore",
        "out/.github/x",
        "out/HEAD.html",
        "out/HEAD/x",
        "out/git~x",
        "out/ä",
    ];
    let archive: Vec<_> = good.iter().flat_map(|name| file(name, "good")).collect();
    let got = state.unpack(&archive, &wanted(&["out"])).expect("unpack");
    assert_eq!((got.files, got.left_out), (good.len() as u64, 0), "{got:?}");
}

/// The first file wins, whether or not the file system tells the two names apart. Neither overwrites the other.
#[test]
fn names_that_differ_in_case_do_not_overwrite_each_other() {
    let state = State::new("case");
    let archive = [
        file("out/File", "first"),
        file("out/file", "second"),
        file("out/\u{e4}", "first"),
        file("out/a\u{308}", "second"),
        file("out/Dir/a", "a"),
        file("out/dir/b", "b"),
    ];
    let got = state.unpack(&archive.concat(), &wanted(&["out"])).expect("unpack");
    assert_eq!(got.files + got.left_out, 6, "{got:?}");
    let read = |name: &str| fs::read_to_string(state.outputs().join("4be1c0/out").join(name)).expect(name);
    for name in ["File", "\u{e4}"] {
        assert_eq!(read(name), "first");
    }
    assert_eq!((read("Dir/a"), read("dir/b")), ("a".into(), "b".into()));
}

/// What `git status` does in a result, which can already happen when a shell shows its prompt.
#[test]
fn git_finds_no_repository_in_a_result() {
    let state = State::new("git");
    let pwned = state.0.join("pwned");
    let config = format!(
        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = \"touch {}; false\"\n",
        pwned.display()
    );
    let inside = |dir: &str| {
        [
            entry(b'5', format!("{dir}/objects").as_bytes(), "", b""),
            entry(b'5', format!("{dir}/refs").as_bytes(), "", b""),
            file(&format!("{dir}/HEAD"), "ref: refs/heads/main\n"),
            file(&format!("{dir}/config"), &config),
        ]
        .concat()
    };
    let status = |dir: &Path| {
        let mut git = std::process::Command::new("git");
        git.args(["-c", "safe.bareRepository=all", "status"]).current_dir(dir);
        // The directory above is not one either.
        git.env("GIT_CEILING_DIRECTORIES", &state.0);
        git.env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1");
        git.output().expect("git").status.success()
    };
    // The attack is one: this is what the archive describes.
    let by_hand = state.0.join("by-hand");
    for dir in ["objects", "refs"] {
        fs::create_dir_all(by_hand.join(dir)).expect("mkdir");
    }
    fs::write(by_hand.join("HEAD"), "ref: refs/heads/main\n").expect("write");
    fs::write(by_hand.join("config"), &config).expect("write");
    assert!(status(&by_hand) && pwned.exists(), "Git runs it");
    fs::remove_file(&pwned).expect("remove");

    let archive = [inside("out"), inside("out/sub"), inside("out/work/.git")].concat();
    let got = state.unpack(&archive, &wanted(&["out"])).expect("unpack");
    assert_eq!(got.left_out, 3, "{got:?}");
    let dir = state.outputs().join("4be1c0");
    for sub in ["", "out", "out/sub", "out/sub/objects"] {
        assert!(!status(&dir.join(sub)), "{sub}");
    }
    assert!(!pwned.exists());
}

#[test]
fn too_much_is_refused_and_leaves_nothing() {
    let state = State::new("limits");
    let mut small = wanted(&["out"]);
    small.max_bytes = 1000;
    let links = |count: usize| {
        let mut archive = file("out/a", &"x".repeat(100));
        for number in 0..count {
            archive.extend(entry(b'1', format!("out/{number}").as_bytes(), "out/a", b""));
        }
        archive
    };
    assert_eq!(state.unpack(&links(9), &small).expect("1000 bytes").bytes, 1000);
    fs::remove_dir_all(state.outputs().join("4be1c0")).expect("remove");
    let deep: Vec<_> = (0..3)
        .flat_map(|n| file(&format!("out/{n}/{}y", "x/".repeat(450)), ""))
        .collect();
    let mut claims = file("out/a", "");
    claims[124..135].copy_from_slice(b"77777777777");
    for (what, archive, why) in [
        ("a small archive with many copies", links(10), "more than 1 kB"),
        ("a large file", file("out/a", &"x".repeat(1001)), "more than 1 kB"),
        ("directories, which count as well", deep, "1000 files"),
        ("a header that is not right", claims, "is broken"),
        (
            "an archive that ends early",
            file("out/a", "abc")[..514].to_vec(),
            "out/a: ",
        ),
        ("no archive", vec![b'x'; 2000], "is broken"),
        ("a sparse file", entry(b'S', b"out/a", "", b""), "sparse"),
    ] {
        let err = state.unpack(&archive, &small).expect_err(what).to_string();
        assert!(err.contains(why), "{what}: {err}");
        assert_eq!(state.names("outputs"), [""; 0], "{what}");
    }
    // Nothing for nobody. A directory of which everything was left out is nothing as well, but not an empty one.
    let links = [
        entry(b'5', b"./out/", "", b""),
        entry(b'2', b"./out/app", "../app", b""),
    ]
    .concat();
    let empty = state.unpack(&entry(b'5', b"./out/", "", b""), &small).expect("empty");
    assert_eq!(empty.paths, ["out"]);
    fs::remove_dir_all(state.outputs().join("4be1c0")).expect("remove");
    for archive in [links, Vec::new(), vec![0; 10240], entry(b'2', b"out", "/etc", b"")] {
        let got = state.unpack(&archive, &small).expect("nothing");
        assert_eq!((got.dir, got.missing), (None, vec!["out".to_owned()]));
        assert_eq!(state.names("outputs"), [""; 0]);
    }
}

#[test]
fn only_some_of_what_is_left_out_is_named() {
    let state = State::new("notes");
    let links = (0..50).flat_map(|n| entry(b'2', format!("out/{n}").as_bytes(), "x", b""));
    // Everything in one `.git` is one thing.
    let git = (0..50).flat_map(|n| file(&format!("out/.git/{n}"), ""));
    let archive: Vec<_> = links.chain(git).collect();
    let got = state.unpack(&archive, &wanted(&["out"])).expect("unpack");
    assert_eq!((got.left_out, got.notes.len()), (51, MAX_NOTES));
}

#[test]
fn names_do_not_make_up_a_line() {
    let state = State::new("row");
    let gap = " ".repeat(80);
    let link = entry(b'2', format!("out/x{gap}moat: y").as_bytes(), "x", b"");
    let archive = [link, file("out/a  b", "two spaces are fine")].concat();
    let got = state.unpack(&archive, &wanted(&["out"])).expect("unpack");
    assert_eq!((got.files, got.left_out), (1, 1), "{got:?}");
    assert!(
        got.notes[0].starts_with("out/x ") && !got.notes[0].contains("  "),
        "{got:?}"
    );
    assert_eq!(state.names("outputs/4be1c0/out"), ["a  b"]);
}

#[test]
fn a_directory_of_the_user_has_to_be_free() {
    let state = State::new("dir");
    let at = |name: &str| Wanted::new(vec!["out".to_owned()], Some(state.0.join(name)), None);
    fs::create_dir(state.0.join("empty")).expect("mkdir");
    fs::create_dir(state.0.join("full")).expect("mkdir");
    fs::write(state.0.join("full/x"), "mine").expect("write");
    symlink(state.0.join("empty"), state.0.join("link")).expect("link");
    symlink(state.0.join("nowhere"), state.0.join("dangling")).expect("link");
    for name in ["full", "full/x", "nowhere/new", "dangling", "images/..", "/"] {
        assert!(at(name).is_err(), "{name}");
    }
    for (name, dir) in [("new", "new"), ("link", "empty"), ("other/", "other")] {
        let before = state.names("");
        let wanted = at(name).expect(name);
        assert_eq!(state.names(""), before, "{name}: only a look");
        let got = state.unpack(&file("out/x", "1"), &wanted).expect(name);
        assert_eq!(got.dir, Some(state.0.join(dir)));
        assert_eq!(state.names(&format!("{dir}/out")), ["x"]);
        let _ = fs::remove_file(state.0.join("archive"));
    }
    assert_eq!(fs::read_to_string(state.0.join("full/x")).expect("read"), "mine");

    // Somebody has put something there while the session ran. The work is not lost.
    let wanted = at("late").expect("free");
    fs::create_dir(state.0.join("late")).expect("mkdir");
    fs::write(state.0.join("late/x"), "mine").expect("write");
    let (target, moved) = Target::for_end(&state.0, "4be1c0", &wanted).expect("target");
    assert!(moved.is_some_and(|why| why.contains("empty directory")));
    assert_eq!(target.dir, state.outputs().join("4be1c0"));
}

#[test]
fn each_get_has_a_directory_of_its_own() {
    let state = State::new("get");
    let wanted = wanted(&["out"]);
    let next = || Target::for_now(&state.0, "4be1c0", &wanted).expect("target");
    let first = next();
    let second = next();
    assert_eq!(second.finish().expect("finish"), state.outputs().join("4be1c0-3"));
    assert_eq!(first.finish().expect("finish"), state.outputs().join("4be1c0-2"));
    // One that failed is free again.
    drop(next());
    assert_eq!(next().dir, state.outputs().join("4be1c0-4"));
    assert_eq!(state.names("outputs"), ["4be1c0-2", "4be1c0-3"]);
}

#[test]
fn old_outputs_are_listed_and_removed() {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let state = State::new("prune");
    let old = |name: &str, days: u32| {
        let dir = state.outputs().join(name);
        fs::create_dir_all(dir.join("sub")).expect("mkdir");
        fs::write(dir.join("sub/x"), "12345").expect("write");
        symlink("/etc/passwd", dir.join("link")).expect("link");
        let time = std::time::SystemTime::now() - DAY * days;
        File::open(&dir).and_then(|dir| dir.set_modified(time)).expect("time");
    };
    let (alive, _log) = state::SessionDir::create(&state.0, None, |_| Ok(false)).expect("session");
    old(&alive.name, 90);
    for (name, days) in [
        ("00000a", 31),
        ("00000a-2", 29),
        ("00000b", 1),
        ("notes", 90),
        ("00000c-x", 90),
    ] {
        old(name, days);
    }
    let list = all(&state.0);
    let names: Vec<_> = list.iter().map(|stored| stored.name.as_str()).collect();
    assert_eq!(names, ["00000b", "00000a-2", "00000a", &alive.name]);
    assert!(
        list.iter().all(|stored| (stored.files, stored.bytes) == (1, 5)),
        "{list:?}"
    );

    let want = |outputs| Pruned {
        outputs,
        bytes: 5 * outputs as u64,
    };
    assert_eq!(prune(&state.0, DAY * 30).expect("prune"), want(1));
    assert_eq!(prune(&state.0, Duration::ZERO).expect("prune"), want(2));
    assert!(state.outputs().join(&alive.name).exists() && Path::new("/etc/passwd").exists());

    // What a killed process has left goes with the next session, but not that of one that runs.
    let unfinished = [".00000a", ".00000b-2", &format!(".{}", alive.name)].map(|name| state.outputs().join(name));
    unfinished.iter().for_each(|dir| fs::create_dir(dir).expect("mkdir"));
    let (_other, _log) = state::SessionDir::create(&state.0, None, |_| Ok(false)).expect("session");
    assert_eq!(unfinished.map(|dir| dir.exists()), [false, false, true]);
    // A `moat get` that is still unpacking when its session is over and the next one starts.
    let get = Target::for_now(&state.0, "00000d", &wanted(&["out"])).expect("target");
    let (_third, _log) = state::SessionDir::create(&state.0, None, |_| Ok(false)).expect("session");
    assert!(get.unfinished().exists());
    let left = get.unfinished().to_owned();
    drop(get);
    fs::create_dir(&left).expect("mkdir");
    let (_fourth, _log) = state::SessionDir::create(&state.0, None, |_| Ok(false)).expect("session");
    assert!(!left.exists(), "nobody works on it");
    for (name, taken) in [("00000c", false), (alive.name.as_str(), true), ("00000a", false)] {
        assert_eq!(
            crate::state::outputs::is_taken(&state.outputs(), name).expect("read"),
            taken,
            "{name}"
        );
    }

    // Others could have put something there.
    fs::set_permissions(state.outputs(), fs::Permissions::from_mode(0o777)).expect("chmod");
    assert!(all(&state.0).is_empty() && prune(&state.0, Duration::ZERO).is_err());
}

#[test]
fn limits_grow_with_what_the_user_allows() {
    let limits = |max| Wanted::new(vec!["a".to_owned()], None, max).expect("wanted").limits();
    assert_eq!(limits(None).time, TIME);
    assert_eq!(limits(Some(5 << 30)).time, TIME * 5);
    assert_eq!(limits(Some(1)).time, TIME);
    assert_eq!(limits(Some(u64::MAX)).bytes, u64::MAX);
    let many = (0..65).map(|n| n.to_string()).collect();
    assert!(Wanted::new(many, None, None).is_err());
}
