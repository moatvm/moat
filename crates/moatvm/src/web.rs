//! `moat web`: a program of its own, `moat-web`, which not everybody has. This only finds it.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use moatvm_session::{Error, dir_from_env};

const PROGRAM: &str = "moat-web";

/// Becomes `moat-web`. Returns only if that fails.
pub fn run(args: Vec<OsString>) -> Result<u8, Error> {
    let own = std::env::current_exe().map_err(|e| Error::Invalid(format!("find this program: {e}")))?;
    let program = find(dir_from_env("MOAT_LIB_DIR")?, &own);
    Err(match become_(Command::new(&program).args(args)) {
        e if e.kind() == io::ErrorKind::NotFound => Error::Invalid(format!(
            "there is no {PROGRAM}. It shows sessions in a browser, is optional and comes by itself: from \
             https://github.com/moatvm/moat/releases into the directory of moat, or with cargo install moatvm-web"
        )),
        e => Error::Invalid(format!("start {}: {e}", program.display())),
    })
}

/// Next to what `moat` needs, then next to `moat`. Otherwise only the name, for the `PATH`.
fn find(lib: Option<PathBuf>, own: &Path) -> PathBuf {
    let dir = own.parent();
    let lib = lib.or_else(|| Some(dir?.parent()?.join("lib/moat")));
    let places = [lib, dir.map(Path::to_owned)].into_iter().flatten();
    let mut programs = places.map(|dir| dir.join(PROGRAM));
    programs.find(|program| program.is_file()).unwrap_or(PROGRAM.into())
}

#[cfg(unix)]
fn become_(command: &mut Command) -> io::Error {
    use std::os::unix::process::CommandExt;
    command.exec()
}

#[cfg(not(unix))]
fn become_(_: &mut Command) -> io::Error {
    io::ErrorKind::Unsupported.into()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn it_is_next_to_moat_or_in_the_path() {
        let dir = std::env::temp_dir().join(format!("moat-find-web-{}", std::process::id()));
        let own = dir.join("bin/moat");
        for part in ["bin", "lib/moat", "other"] {
            fs::create_dir_all(dir.join(part)).expect("mkdir");
        }
        assert_eq!(find(None, &own), Path::new(PROGRAM));
        for part in ["bin", "lib/moat"] {
            let program = dir.join(part).join(PROGRAM);
            fs::write(&program, "").expect("write");
            assert_eq!(find(None, &own), program);
        }
        // Without one in the directory that the user has named, the others count.
        let other = dir.join("other");
        assert_eq!(find(Some(other.clone()), &own), dir.join("bin").join(PROGRAM));
        fs::write(other.join(PROGRAM), "").expect("write");
        assert_eq!(find(Some(other.clone()), &own), other.join(PROGRAM));
        fs::remove_dir_all(&dir).expect("remove");
    }
}
