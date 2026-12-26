//! Terminals for tests. The programs on them are this test binary, started again, because the code works on the standard
//! streams of its process.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, Signal, kill_process};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, Winsize, tcgetattr, tcsetwinsize};

const PATIENCE: Duration = Duration::from_secs(30);

pub struct Pty {
    /// What the person has: writing is typing, reading is looking.
    screen: File,
    /// What the program has.
    terminal: File,
    pub seen: String,
}

impl Pty {
    pub fn new(rows: u16, cols: u16) -> Self {
        let screen = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC).expect("openpt");
        grantpt(&screen).expect("grantpt");
        unlockpt(&screen).expect("unlockpt");
        let name = ptsname(&screen, Vec::new()).expect("ptsname");
        let name = name.into_string().expect("name");
        let terminal = File::options().read(true).write(true).open(name).expect("open");
        let pty = Self {
            screen: screen.into(),
            terminal,
            seen: String::new(),
        };
        pty.set_size(rows, cols);
        pty
    }

    /// Starts an ignored test of this binary on the terminal.
    pub fn run(&self, test: &str, env: &[(&str, &str)]) -> Child {
        let end = || Stdio::from(self.terminal.try_clone().expect("clone"));
        Command::new(std::env::current_exe().expect("this program"))
            .args(["--exact", "--ignored", "--nocapture", test])
            .envs(env.iter().copied())
            .stdin(end())
            .stdout(end())
            .stderr(end())
            .spawn()
            .expect("start")
    }

    fn set_size(&self, rows: u16, cols: u16) {
        let size = Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        tcsetwinsize(&self.screen, size).expect("resize");
    }

    /// The kernel tells only programs whose controlling terminal this is, so the signal comes from here.
    pub fn resize(&self, rows: u16, cols: u16, child: &Child) {
        self.set_size(rows, cols);
        kill_process(Pid::from_child(child), Signal::WINCH).expect("signal");
    }

    pub fn type_in(&mut self, keys: &[u8]) {
        self.screen.write_all(keys).expect("type");
    }

    /// Whether a line is only passed on when it is complete, as at a shell.
    pub fn canonical(&self) -> bool {
        let modes = tcgetattr(&self.terminal).expect("tcgetattr").local_modes;
        modes.contains(LocalModes::ICANON)
    }

    /// Looks until `text` has been written since the last time that [`Pty::forget`] was called.
    pub fn wait_for(&mut self, text: &str) {
        let until = Instant::now() + PATIENCE;
        while !self.seen.contains(text) {
            assert!(Instant::now() < until, "waiting for {text:?}: {:?}", self.seen);
            let pause = Timespec {
                tv_sec: 0,
                tv_nsec: 100_000_000,
            };
            if poll(&mut [PollFd::new(&self.screen.as_fd(), PollFlags::IN)], Some(&pause)).expect("poll") > 0 {
                let mut buf = [0; 4096];
                let n = self.screen.read(&mut buf).expect("read");
                self.seen += &String::from_utf8_lossy(&buf[..n]);
            }
        }
    }

    pub fn forget(&mut self) {
        self.seen.clear();
    }
}
