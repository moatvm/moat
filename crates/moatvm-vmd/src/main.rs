//! Makes one microVM for whoever is at the other end of standard input. systemd starts it once per connection. See
//! `docs/vmd.md`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    // Lines on standard error are for the administrator. systemd puts them into the journal.
    let say = |text: &str| {
        use std::io::Write;
        // Not eprintln!, which panics when nobody takes it.
        let _ = writeln!(std::io::stderr(), "{text}");
    };
    match linux::run(&say) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            say(&e.to_string());
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("moat-vmd runs only on Linux");
    ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{self, File};
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    use moatvm_vm::HostConfig;
    use moatvm_vmd::Config;
    use nix::sys::signal::{SigSet, Signal};
    use nix::sys::signalfd::{SfdFlags, SignalFd};
    use rustix::fs::Mode;

    pub fn run(say: &dyn Fn(&str)) -> io::Result<()> {
        // It could not wait for its programs then, and there is no safe way to change it from here.
        if ignored(Signal::SIGCHLD)? {
            return Err(io::Error::other(
                "SIGCHLD is ignored: whatever starts moat-vmd has to change that",
            ));
        }
        rustix::process::umask(Mode::from_raw_mode(0o022));
        // Before there is another thread. Programs that this one starts get the usual signals back.
        let mut signals = SigSet::empty();
        signals.add(Signal::SIGTERM);
        signals.thread_block()?;
        let stop = SignalFd::with_flags(&signals, SfdFlags::SFD_CLOEXEC)?;

        // None of the programs it starts gets the connection: as long as one had it, it would not close.
        let connection = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdin(), 3)?;
        rustix::stdio::dup2_stdin(File::open("/dev/null")?)?;

        let parts = std::env::current_exe()?;
        let part = |name: &str| -> io::Result<PathBuf> {
            let path = parts.with_file_name(name);
            only_roots(&path).map(|()| path)
        };
        let config = Config {
            host: HostConfig {
                dir: "/var/lib/moat-vmd".into(),
                firecracker: part("firecracker")?,
                jailer: part("jailer")?,
                kernel: part("vmlinux")?,
                mke2fs: part("mke2fs")?,
            },
            places: "/run/moat/users".into(),
        };
        moatvm_vmd::serve(connection, &stop, &config, say)
    }

    fn ignored(signal: Signal) -> io::Result<bool> {
        let status = fs::read_to_string("/proc/self/status")?;
        let mask = status.lines().find_map(|line| line.strip_prefix("SigIgn:"));
        let mask = mask.and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok());
        Ok(mask.is_none_or(|mask| mask & (1 << (signal as u32 - 1)) != 0))
    }

    /// Checks that only root can change what is at `path`, up to `/`.
    fn only_roots(path: &Path) -> io::Result<()> {
        for path in path.ancestors() {
            let what = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
            let metadata = fs::symlink_metadata(path).map_err(what)?;
            if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || metadata.is_symlink() {
                return Err(what(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "somebody else than root could change it, so moat-vmd does not use it",
                )));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn what_others_can_change_is_not_used() {
            only_roots(Path::new("/proc/self")).expect_err("a link");
            only_roots(Path::new("/tmp")).expect_err("everybody can write there");
            only_roots(Path::new("/nowhere")).expect_err("it does not exist");
            only_roots(Path::new("/proc/version")).expect("only root");
            let own = std::env::current_exe().expect("this program");
            // Not if root has built it in a directory of root's.
            if fs::metadata(&own).expect("metadata").uid() != 0 {
                only_roots(&own).expect_err("it belongs to somebody else");
            }
        }

        #[test]
        fn ignored_signals_are_noticed() {
            assert!(!ignored(Signal::SIGCHLD).expect("read"));
            // The standard library sets this in every program.
            assert!(ignored(Signal::SIGPIPE).expect("read"));
        }
    }
}
