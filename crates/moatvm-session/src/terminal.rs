//! The terminal of the user, and all that a program in the guest may do with it.

pub(crate) mod fence;
pub(crate) mod filter;
pub(crate) mod keys;
pub(crate) mod menu;
pub(crate) mod modes;
#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) mod pty;
pub(crate) mod screen;
pub(crate) mod signals;
pub(crate) mod streams;
pub mod tell;
pub(crate) mod typing;

use std::io::{self, IsTerminal};

use moatvm_proto::WinSize;
use rustix::event::Timespec;
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};

use crate::{Error, Result};

/// SIGHUP, as the guest knows it: the program's output has nowhere to go any more.
pub(crate) const HANGUP: u8 = 1;
/// How soon the reader of the input notices that the program has ended.
pub(crate) const INPUT_PAUSE: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 50_000_000,
};

/// Whether a program gets a terminal: only if a person can both read and type.
pub fn interactive() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

/// The size of the user's terminal.
pub(crate) fn size() -> WinSize {
    match tcgetwinsize(io::stdout()) {
        Ok(size) if size.ws_row > 0 && size.ws_col > 0 => WinSize {
            rows: size.ws_row,
            cols: size.ws_col,
        },
        _ => WinSize { rows: 24, cols: 80 },
    }
}

/// What a program can find out about the user's terminal from its environment.
pub(crate) fn environment() -> Vec<(String, String)> {
    let value = |name: &str| Some((name.to_owned(), std::env::var(name).ok()?));
    ["TERM", "COLORTERM"].into_iter().filter_map(value).collect()
}

/// The size and the environment of the terminal that the agent gets. Without a terminal of the user's it is one as most
/// are, and whoever attaches later changes the size.
pub(crate) fn for_agent() -> (WinSize, Vec<(String, String)>) {
    if interactive() {
        return (size(), environment());
    }
    let term = ("TERM".to_owned(), "xterm-256color".to_owned());
    (WinSize { rows: 24, cols: 80 }, vec![term])
}

/// The terminal passes every key on as it is, until this is dropped.
pub struct RawMode(Termios);

impl RawMode {
    pub fn start() -> Result<Self> {
        let failed = |e: rustix::io::Errno| Error::io("set up the terminal", e.into());
        let before = tcgetattr(io::stdin()).map_err(failed)?;
        let mut raw = before.clone();
        raw.make_raw();
        tcsetattr(io::stdin(), OptionalActions::Now, &raw).map_err(failed)?;
        Ok(Self(before))
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // Flush: an answer of the terminal to a question of the guest must not end up in the user's shell.
        let _ = tcsetattr(io::stdin(), OptionalActions::Flush, &self.0);
    }
}
