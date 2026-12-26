//! PROOF OF CONCEPT. Makes one VM for whoever is at the other end of standard input, a Unix socket. systemd starts one
//! per connection (`Accept=yes`); `sudo` can as well.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("moat-vmd: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Everything that runs or boots has to be root's, in directories only root can change.
fn check(path: &Path) -> Result<(), String> {
    for path in path.ancestors() {
        let m = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 || m.is_symlink() {
            return Err(format!("{} can be changed by others than root", path.display()));
        }
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let text = |e: &dyn std::fmt::Display| e.to_string();
    // Only from where this program is, never from the environment or an argument.
    let program = std::env::current_exe().map_err(|e| text(&e))?;
    let parts = program.parent().ok_or("no directory")?;
    let part = |name: &str| -> Result<PathBuf, String> {
        let path = parts.join(name);
        check(&path).map(|()| path)
    };
    let config = moatvm_vm::HostConfig {
        dir: "/var/lib/moat-vmd".into(),
        firecracker: part("firecracker")?,
        jailer: part("jailer")?,
        kernel: part("vmlinux")?,
    };
    let stdin = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdin(), 3).map_err(|e| text(&e))?;
    // The children (ip, nft, the jailer) must not hold the connection open.
    let null = std::fs::File::open("/dev/null").map_err(|e| text(&e))?;
    rustix::stdio::dup2_stdin(&null).map_err(|e| text(&e))?;
    moatvm_vm::service::serve(stdin.into(), config).map_err(|e| text(&e))
}
