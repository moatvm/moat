//! Terminals for tests. The programs on them are this test binary, started again, because the code works on the standard
//! streams of its process.

use std::collections::VecDeque;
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
    /// How long the terminal takes to answer a question, as on a slow connection. Such an answer comes in two pieces, and
    /// the second one is its last letter.
    pub lag: Option<Duration>,
    /// Whether it answers at all.
    pub answers: bool,
    /// What was not looked at for questions yet.
    unread: String,
    replies: VecDeque<(Instant, Vec<u8>)>,
}

/// The answers of a terminal to the questions in `output`, and what of it can be the start of another one. It knows
/// where the cursor is only if that was said just before.
fn replies(output: &str) -> (Vec<String>, String) {
    let (mut replies, mut place) = (Vec::new(), "1;1");
    let mut rest = output;
    while let Some(start) = rest.find("\x1b[") {
        let sequence = &rest[start + 2..];
        let Some(end) = sequence.find(|c: char| ('@'..='~').contains(&c)) else {
            return (replies, rest[start..].to_owned());
        };
        let parameters = &sequence[..end];
        match sequence.as_bytes()[end] {
            b'H' => place = parameters,
            b'n' if parameters == "6" => replies.push(format!("\x1b[{place}R")),
            b'p' if parameters.ends_with('$') => replies.push(format!("\x1b[{};2$y", parameters.trim_end_matches('$'))),
            _ => {}
        }
        rest = &sequence[end + 1..];
    }
    let is_start = rest.ends_with('\x1b');
    (replies, if is_start { "\x1b".to_owned() } else { String::new() })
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
            lag: None,
            answers: true,
            unread: String::new(),
            replies: VecDeque::new(),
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
            self.turn();
        }
    }

    /// Looks for as long as that, whatever comes.
    pub fn look(&mut self, time: Duration) {
        let until = Instant::now() + time;
        while Instant::now() < until {
            self.turn();
        }
    }

    /// Reads what is there, or comes within a moment, and gives the answers that are due.
    fn turn(&mut self) {
        while let Some((_, reply)) = self.replies.pop_front_if(|(due, _)| *due <= Instant::now()) {
            // Nothing that the user types can come in between.
            let (start, last) = reply.split_at(reply.len() - 1);
            self.type_in(start);
            std::thread::sleep(Duration::from_millis(20));
            self.type_in(last);
        }
        let pause = Timespec {
            tv_sec: 0,
            tv_nsec: 10_000_000,
        };
        if poll(&mut [PollFd::new(&self.screen.as_fd(), PollFlags::IN)], Some(&pause)).expect("poll") == 0 {
            return;
        }
        let mut buf = [0; 4096];
        let n = self.screen.read(&mut buf).expect("read");
        let text = String::from_utf8_lossy(&buf[..n]);
        self.seen += &text;
        if !self.answers {
            return;
        }
        self.unread += &text;
        let (replies, unread) = replies(&self.unread);
        self.unread = unread;
        for reply in replies {
            let reply = reply.into_bytes();
            let Some(lag) = self.lag else {
                self.type_in(&reply);
                continue;
            };
            self.replies.push_back((Instant::now() + lag, reply));
        }
    }

    pub fn forget(&mut self) {
        self.seen.clear();
    }
}
