//! The system calls that neither std nor nix has a safe function for. All `unsafe` code of the crate is here.

use std::ffi::CString;
use std::io;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus};

use moatvm_proto::WinSize;
use nix::errno::Errno;
use nix::fcntl::{self, OFlag};
use nix::libc;
use nix::sys::stat::Mode;
use nix::unistd::{self, Gid, Uid};

use crate::resolve::User;

/// Collects one child that has ended, whichever it is. `None` if none has; an error if there are no children.
///
/// nix's `waitpid` fails for a child killed by a real-time signal, and does not say which child it was.
#[allow(unsafe_code, reason = "neither std nor nix has a safe function for this")]
pub fn wait_any() -> io::Result<Option<(i32, ExitStatus)>> {
    let mut status = 0;
    // SAFETY: waitpid writes one int through the pointer, which is valid for the call.
    let pid = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
    match pid {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(None),
        pid => Ok(Some((pid, ExitStatus::from_raw(status)))),
    }
}

/// Sets the size of a terminal; the kernel tells the program with SIGWINCH.
#[allow(unsafe_code, reason = "neither std nor nix has a safe function for this")]
pub fn set_window_size(terminal: impl AsFd, size: WinSize) -> io::Result<()> {
    let size = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads a winsize through the pointer, which is valid for the call.
    let result = unsafe { libc::ioctl(terminal.as_fd().as_raw_fd(), libc::TIOCSWINSZ, &raw const size) };
    Errno::result(result)?;
    Ok(())
}

/// Makes `command` start in a session of its own, with `terminal` (a path) as its controlling terminal, and as `user`
/// unless that is `None`.
#[allow(unsafe_code, reason = "neither std nor nix has a safe function for this")]
pub fn new_session(command: &mut Command, terminal: Option<CString>, user: Option<&User>) {
    let ids = user.map(|user| {
        let groups: Vec<Gid> = user.groups.iter().copied().map(Gid::from_raw).collect();
        (Uid::from_raw(user.uid), Gid::from_raw(user.gid), groups)
    });
    let in_child = move || {
        unistd::setsid()?;
        if let Some(path) = &terminal {
            // A session leader without a controlling terminal gets the first one it opens.
            drop(fcntl::open(
                path.as_c_str(),
                OFlag::O_RDWR | OFlag::O_CLOEXEC,
                Mode::empty(),
            )?);
        }
        if let Some((uid, gid, groups)) = &ids {
            unistd::setgroups(groups)?;
            unistd::setgid(*gid)?;
            unistd::setuid(*uid)?;
        }
        Ok(())
    };
    // SAFETY: the closure runs between fork and exec, where other threads' locks may be held for ever. It only makes
    // system calls: everything it needs was allocated before, and turning an errno into an io::Error does not allocate.
    unsafe {
        command.pre_exec(in_child);
    }
}
