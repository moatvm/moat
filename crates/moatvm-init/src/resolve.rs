//! Turns what the host asks to run into what the kernel needs: numeric ids, a path, a complete environment.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use moatvm_proto::Exec;

/// The search path when the environment has none, as in container runtimes.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// A user of the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    /// Supplementary groups, with `gid`.
    pub groups: Vec<u32>,
    pub home: String,
}

/// Everything needed to start a program. The environment may hold secrets, so there is no `Debug`.
pub struct Program {
    pub path: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cwd: PathBuf,
    pub user: User,
}

impl Program {
    /// Looks up `exec` in the file system at `root`, which is `/` in the guest. Errors do not quote the environment.
    pub fn resolve(root: &Path, exec: Exec, hostname: &str) -> Result<Self, String> {
        let name = exec
            .args
            .first()
            .filter(|name| !name.is_empty())
            .ok_or("no program given")?;
        if exec.args.iter().any(|arg| arg.contains('\0')) {
            return Err("an argument contains a NUL byte".to_owned());
        }
        let user = User::lookup(root, &exec.user)?;

        let mut env = exec.env;
        // std::process::Command takes any key; one with '=' would silently become another variable.
        if env
            .iter()
            .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'))
        {
            return Err("the environment has an invalid entry".to_owned());
        }
        for (key, default) in [("PATH", DEFAULT_PATH), ("HOME", &user.home), ("HOSTNAME", hostname)] {
            env.entry(key.to_owned()).or_insert_with(|| default.to_owned());
        }

        let cwd = PathBuf::from(if exec.cwd.is_empty() { "/" } else { &exec.cwd });
        if !cwd.is_absolute() {
            return Err(format!("working directory {} is not absolute", cwd.display()));
        }
        if !inside(root, &cwd).is_dir() {
            return Err(format!("working directory {} does not exist", cwd.display()));
        }

        let path = find(root, name, &cwd, &env["PATH"])?;
        Ok(Self {
            path,
            args: exec.args,
            env,
            cwd,
            user,
        })
    }
}

/// `path` as seen in the file system at `root`.
fn inside(root: &Path, path: &Path) -> PathBuf {
    root.join(path.strip_prefix("/").unwrap_or(path))
}

/// Finds the executable for `name` as a shell would.
fn find(root: &Path, name: &str, cwd: &Path, search: &str) -> Result<PathBuf, String> {
    if name.contains('/') {
        let path = cwd.join(name);
        return match executable(&inside(root, &path)) {
            Ok(()) => Ok(path),
            Err(reason) => Err(format!("{name}: {reason}")),
        };
    }
    // A relative entry in PATH would mean the working directory, which the agent fills. Leave it out.
    search
        .split(':')
        .map(Path::new)
        .filter(|dir| dir.is_absolute() && dir.components().all(|part| part != Component::ParentDir))
        .map(|dir| dir.join(name))
        .find(|path| executable(&inside(root, path)).is_ok())
        .ok_or_else(|| format!("{name}: not found in PATH"))
}

fn executable(path: &Path) -> Result<(), String> {
    let meta = fs::metadata(path).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => "not found".to_owned(),
        _ => err.to_string(),
    })?;
    if !meta.is_file() {
        return Err("not a regular file".to_owned());
    }
    if meta.permissions().mode() & 0o111 == 0 {
        return Err("not executable".to_owned());
    }
    Ok(())
}

impl User {
    /// Resolves `name`, `uid`, `name:group` or `uid:gid` as container runtimes do: a number needs no entry in
    /// `/etc/passwd`, a name does. Without a group, a user found there gets the groups it is a member of.
    pub fn lookup(root: &Path, spec: &str) -> Result<Self, String> {
        let (name, group) = match spec.split_once(':') {
            Some((name, group)) => (name, Some(group)),
            None => (spec, None),
        };
        let name = if name.is_empty() { "0" } else { name };

        let passwd = read_fields(root, "/etc/passwd")?;
        let id: Option<u32> = name.parse().ok();
        // name:password:uid:gid:comment:home:shell
        let entry = passwd.iter().find_map(|fields| {
            let [entry_name, _, uid, gid, _, home, ..] = &fields[..] else {
                return None;
            };
            let (uid, gid) = (uid.parse().ok()?, gid.parse().ok()?);
            let found = id.map_or(entry_name == name, |id| id == uid);
            found.then_some((entry_name, uid, gid, home))
        });
        let (uid, mut gid) = match (entry, id) {
            (Some((_, uid, gid, _)), _) => (uid, gid),
            (None, Some(uid)) => (uid, 0),
            (None, None) => return Err(format!("no user {name:?} in /etc/passwd")),
        };
        let home = entry
            .map(|(_, _, _, home)| home.clone())
            .filter(|home| !home.is_empty());

        // name:password:gid:member,member
        let groups: Vec<_> = read_fields(root, "/etc/group")?
            .into_iter()
            .filter_map(|fields| {
                let [name, _, gid, members, ..] = &fields[..] else {
                    return None;
                };
                Some((name.clone(), gid.parse::<u32>().ok()?, members.clone()))
            })
            .collect();
        let mut member_of = Vec::new();
        if let Some(group) = group {
            gid = match group.parse() {
                Ok(gid) => gid,
                Err(_) => groups
                    .iter()
                    .find_map(|(name, gid, _)| (name == group).then_some(*gid))
                    .ok_or_else(|| format!("no group {group:?} in /etc/group"))?,
            };
        } else if let Some((name, ..)) = entry {
            let is_member = |members: &str| members.split(',').any(|member| member.trim() == name);
            member_of.extend(
                groups
                    .iter()
                    .filter(|(_, group, members)| *group != gid && is_member(members))
                    .map(|(_, group, _)| *group),
            );
        }
        member_of.insert(0, gid);
        Ok(Self {
            uid,
            gid,
            groups: member_of,
            home: home.unwrap_or_else(|| "/".to_owned()),
        })
    }
}

/// The lines of a file such as `/etc/passwd`, split at the colons. A missing file is empty: minimal images have none.
fn read_fields(root: &Path, name: &str) -> Result<Vec<Vec<String>>, String> {
    let content = match fs::read(inside(root, Path::new(name))) {
        Ok(content) => content,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("{name}: {err}")),
    };
    Ok(String::from_utf8_lossy(&content)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split(':').map(str::to_owned).collect())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small file system. Each test gets its own directory.
    struct Root(PathBuf);

    impl Root {
        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("moat-init-resolve-{test}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let root = Self(dir);
            root.file(
                "etc/passwd",
                0o644,
                "root:x:0:0:root:/root:/bin/sh\n# comment\nbroken:x\nagent:x:1000:1000::/home/agent:/bin/sh\n",
            );
            root.file(
                "etc/group",
                0o644,
                "root:x:0:\nagent:x:1000:\ndocker:x:998:other, agent\nstaff:x:50:\n",
            );
            root.file("usr/bin/claude", 0o755, "");
            root.file("usr/bin/README", 0o644, "");
            root.file("work/run.sh", 0o755, "");
            root
        }

        fn file(&self, path: &str, mode: u32, content: &str) {
            let path = self.0.join(path);
            fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
            fs::write(&path, content).expect("write");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn users() {
        let root = Root::new("users");
        #[rustfmt::skip]
        let cases = [
            ("", Ok((0, 0, vec![0], "/root"))),
            ("agent", Ok((1000, 1000, vec![1000, 998], "/home/agent"))),
            ("1000", Ok((1000, 1000, vec![1000, 998], "/home/agent"))),
            ("agent:staff", Ok((1000, 50, vec![50], "/home/agent"))),
            ("agent:7", Ok((1000, 7, vec![7], "/home/agent"))),
            ("4242", Ok((4242, 0, vec![0], "/"))),
            ("4242:4243", Ok((4242, 4243, vec![4243], "/"))),
            ("nobody", Err("no user \"nobody\" in /etc/passwd")),
            ("agent:wheel", Err("no group \"wheel\" in /etc/group")),
            ("agent:", Err("no group \"\" in /etc/group")),
            ("-1", Err("no user \"-1\" in /etc/passwd")),
        ];
        for (spec, want) in cases {
            let got = User::lookup(&root.0, spec);
            let want = want.map_err(str::to_owned).map(|(uid, gid, groups, home)| User {
                uid,
                gid,
                groups,
                home: home.to_owned(),
            });
            assert_eq!(got, want, "{spec:?}");
        }
    }

    #[test]
    fn programs() {
        let root = Root::new("programs");
        #[rustfmt::skip]
        let cases = [
            ("claude", "", None, Ok("/usr/bin/claude")),
            ("/usr/bin/claude", "", None, Ok("/usr/bin/claude")),
            ("./run.sh", "/work", None, Ok("/work/./run.sh")),
            ("run.sh", "/work", None, Err("run.sh: not found in PATH")),
            ("run.sh", "/work", Some("::.:/usr/../work"), Err("run.sh: not found in PATH")),
            ("run.sh", "", Some("/nowhere:/work"), Ok("/work/run.sh")),
            ("README", "", None, Err("README: not found in PATH")),
            ("/usr/bin/README", "", None, Err("/usr/bin/README: not executable")),
            ("/usr/bin", "", None, Err("/usr/bin: not a regular file")),
            ("/no", "", None, Err("/no: not found")),
            ("", "", None, Err("no program given")),
            ("claude", "work", None, Err("working directory work is not absolute")),
            ("claude", "/nowhere", None, Err("working directory /nowhere does not exist")),
        ];
        for (name, cwd, path, want) in cases {
            let exec = Exec {
                args: vec![name.to_owned()],
                cwd: cwd.to_owned(),
                env: path
                    .map(|path| ("PATH".to_owned(), path.to_owned()))
                    .into_iter()
                    .collect(),
                ..Exec::default()
            };
            let got = Program::resolve(&root.0, exec, "vm").map(|program| program.path);
            assert_eq!(
                got,
                want.map(PathBuf::from).map_err(str::to_owned),
                "{name:?} in {cwd:?}"
            );
        }
    }

    #[test]
    fn environment() {
        let root = Root::new("environment");
        let resolve = |key: &str, value: &str| {
            let exec = Exec {
                args: vec!["claude".to_owned()],
                env: BTreeMap::from([(key.to_owned(), value.to_owned())]),
                user: "agent".to_owned(),
                ..Exec::default()
            };
            Program::resolve(&root.0, exec, "vm").map(|program| program.env)
        };
        let env = resolve("HOME", "/work").expect("valid");
        let got: Vec<_> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(got, [("HOME", "/work"), ("HOSTNAME", "vm"), ("PATH", DEFAULT_PATH)]);

        for (key, value) in [("", "hunter2"), ("A=B", "hunter2"), ("A", "hunter2\0")] {
            let err = resolve(key, value).expect_err("invalid");
            assert_eq!(err, "the environment has an invalid entry");
        }
    }
}
