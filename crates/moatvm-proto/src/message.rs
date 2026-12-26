use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// What the host asks for. It is the first frame of a connection and decides what the connection is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Answered with [`Reply::Hello`].
    Hello,
    /// Start a program. Answered with [`Reply::Started`], then its streams until an `Exit` frame.
    Exec(Exec),
    /// Send a signal, by its Linux number, to the main process of a running `exec`.
    Signal { process: u64, signal: u8 },
    /// Change the size of the terminal of a running `exec`.
    Resize { process: u64, size: WinSize },
    /// Write a file. After [`Reply::Ok`] the host sends the content and `Eof`; a second [`Reply::Ok`] says that the
    /// file is complete. It appears under its name only then. Missing directories are created.
    PutFile {
        path: String,
        /// Permission bits, such as `0o644`.
        mode: u32,
        /// Who gets the file, as in [`Exec::user`].
        user: String,
    },
    /// Read a regular file. After [`Reply::Ok`] the guest sends the content and `Eof`.
    GetFile { path: String },
    /// Connect to a TCP port on the guest's loopback interface. After [`Reply::Ok`] both sides send `Data` and `Eof`.
    Connect { port: u16 },
    /// Set the clock to the host's time of day, in milliseconds since 1970, if it is behind.
    SetClock { unix_ms: u64 },
    /// End the VM: SIGTERM to every process, SIGKILL to what is left after `grace_ms`, sync, reboot.
    Shutdown { grace_ms: u32 },
}

/// A program to run in the guest.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exec {
    /// The program and its arguments. A name without a slash is looked up in the `PATH` of `env`.
    pub args: Vec<String>,
    /// The environment. The guest adds `PATH`, `HOME` and `HOSTNAME` when they are missing.
    pub env: BTreeMap<String, String>,
    /// The working directory, absolute. Empty means `/`.
    pub cwd: String,
    /// `name`, `uid`, `name:group` or `uid:gid`, from the guest's `/etc/passwd` and `/etc/group`. Empty means root.
    pub user: String,
    /// The size of the terminal to run it at, or `None` for pipes.
    pub tty: Option<WinSize>,
}

/// Leaves out the values of the environment, which may be secrets.
impl fmt::Debug for Exec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exec")
            .field("args", &self.args)
            .field("env", &self.env.keys())
            .field("cwd", &self.cwd)
            .field("user", &self.user)
            .field("tty", &self.tty)
            .finish()
    }
}

/// The size of a terminal, in characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinSize {
    pub rows: u16,
    pub cols: u16,
}

/// The guest's answer to a [`Request`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    Hello {
        version: u32,
        /// When `moat-init` started and when it began to listen, in microseconds since the guest's kernel started.
        started_us: u64,
        ready_us: u64,
    },
    Ok,
    /// The program runs. `process` names it in later requests.
    Started {
        process: u64,
    },
    /// The operation failed.
    Error {
        message: String,
    },
}

/// How a program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exit {
    /// The exit code, or 128 + `signal` when a signal ended the program.
    pub code: u8,
    pub signal: Option<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_is_stable() {
        let exec = Exec {
            args: vec!["claude".into()],
            env: BTreeMap::from([("A".into(), "b".into())]),
            tty: Some(WinSize { rows: 24, cols: 80 }),
            ..Exec::default()
        };
        #[rustfmt::skip]
        let requests = [
            (Request::Hello, r#"{"op":"hello"}"#),
            (Request::Exec(exec),
             r#"{"op":"exec","args":["claude"],"env":{"A":"b"},"cwd":"","user":"","tty":{"rows":24,"cols":80}}"#),
            (Request::Signal { process: 1, signal: 15 }, r#"{"op":"signal","process":1,"signal":15}"#),
            (Request::Connect { port: 3000 }, r#"{"op":"connect","port":3000}"#),
            (Request::SetClock { unix_ms: 1_798_308_348_000 }, r#"{"op":"set_clock","unix_ms":1798308348000}"#),
        ];
        for (request, json) in requests {
            assert_eq!(serde_json::to_string(&request).expect("encode"), json);
            assert_eq!(serde_json::from_str::<Request>(json).expect("decode"), request);
        }
        let replies = [
            (Reply::Ok, r#"{"reply":"ok"}"#),
            (Reply::Started { process: 7 }, r#"{"reply":"started","process":7}"#),
        ];
        for (reply, json) in replies {
            assert_eq!(serde_json::to_string(&reply).expect("encode"), json);
            assert_eq!(serde_json::from_str::<Reply>(json).expect("decode"), reply);
        }
    }

    #[test]
    fn debug_output_has_no_environment_values() {
        let exec = Exec {
            env: BTreeMap::from([("ANTHROPIC_API_KEY".into(), "hunter2".into())]),
            ..Exec::default()
        };
        let text = format!("{:?}", Request::Exec(exec));
        assert!(text.contains("ANTHROPIC_API_KEY"), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }
}
