//! What a session process and the commands of the user say to each other over the session's socket. The frames are those
//! of the protocol with the guest ([`moatvm_proto::frame`]), with other messages in them. See `docs/attach.md`.

use std::fmt;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use moatvm_proto::frame::{self, Kind, Message};
use moatvm_proto::{Exec, WinSize};
use moatvm_proxy::{Answer, Question};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
    recvmsg, sendmsg,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::state::label::{Label, Names};

/// Changes with every change of the messages. A session that runs keeps the version it was started with.
pub(crate) const VERSION: u32 = 6;

/// The first message of a connection. The version is read before the rest, which another version may not understand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Open {
    pub version: u32,
    #[serde(flatten)]
    pub op: Op,
}

/// Only the version of an [`Open`].
#[derive(Deserialize)]
pub(crate) struct AnyOpen {
    pub version: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum Op {
    /// Answered with [`Event::Info`].
    Info,
    /// Shows the agent on a terminal of this size. Answered with [`Event::Started`], then `Data` in both directions and
    /// [`Control`] messages. Whoever was attached is not any more.
    Attach { size: WinSize },
    /// Answered with [`Event::Dialed`] and a connection to `moat-init` in the VM ([`receive_stream`]).
    Dial,
    /// Ends the agent as SIGTERM does. Then the session tells how it goes on, until it ends.
    Stop,
}

/// From an attached terminal, besides what is typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "control", rename_all = "snake_case")]
pub(crate) enum Control {
    Resize {
        size: WinSize,
    },
    /// The terminal has shown something else meanwhile. Answered with [`Event::Redraw`].
    Redraw,
    /// As [`Op::Stop`].
    Stop,
    /// What the user says to a [`Question`], with the request that was shown with it.
    Answer {
        question: u64,
        request: Option<u64>,
        answer: Answer,
    },
}

/// From the session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(crate) enum Event {
    Info(Box<Info>),
    Dialed,
    /// Something for the user, one or more lines.
    Say {
        text: String,
    },
    /// While the session starts: this takes some time. What was before it is done.
    Step {
        text: String,
    },
    /// The last step is done.
    StepDone,
    /// Why the session has failed.
    Failed {
        text: String,
    },
    /// The agent has the terminal from now on. With [`Start::detached`] it has only that of the session.
    Started {
        session: String,
        label: Option<Label>,
    },
    /// The next `Data` shows the whole screen again.
    Redraw,
    /// All questions that are open now.
    Questions {
        open: Vec<Question>,
    },
    /// The terminal belongs to the agent no longer, but the agent goes on.
    Detached {
        why: String,
    },
    /// The agent has ended. What the session says next is about its work.
    Ended,
    Error {
        message: String,
    },
}

/// The state of a session, for `moat ls` and for commands that work with its VM.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    pub name: String,
    /// What the user calls it.
    pub label: Option<Label>,
    pub agent: String,
    pub state: State,
    /// How many questions wait for the user.
    pub questions: usize,
    /// How long it has been running.
    pub seconds: u64,
    pub repository: PathBuf,
    /// The commit the agent started from, and how the repository names its objects.
    pub base: String,
    pub object_format: String,
    /// How programs run in the VM: the user, the environment, the directory. Without arguments.
    pub exec: Exec,
    /// Nothing as long as the VM starts, when it has ended, and where nobody knows.
    pub usage: Option<Usage>,
}

impl Info {
    pub fn names(&self) -> Names<'_> {
        Names::new(&self.name, self.label.as_ref())
    }
}

/// What the VM of a session takes from this machine, by the machine's own account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// The time of all its CPUs together so far.
    pub cpu: Duration,
    /// When that was, since the session has started. What it takes at the moment is the difference between two answers.
    pub at: Duration,
    /// In bytes, and what the VM has at most.
    pub memory: u64,
    pub memory_size: u64,
}

impl Usage {
    /// How much the VM has taken of the CPUs since an earlier answer. One CPU is `100%`.
    pub fn cpu_since(&self, before: &Self) -> Option<String> {
        let time = self.at.checked_sub(before.at).filter(|time| !time.is_zero())?;
        let taken = self.cpu.saturating_sub(before.cpu);
        Some(format!("{:.0}%", taken.as_secs_f64() / time.as_secs_f64() * 100.0))
    }

    /// Such as `2.6 of 4.0 GiB`.
    pub fn memory(&self) -> String {
        let gib = |bytes: u64| bytes as f64 / f64::from(1 << 30);
        format!("{:.1} of {:.1} GiB", gib(self.memory), gib(self.memory_size))
    }
}

/// Leaves out the environment.
impl fmt::Debug for Info {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Info({}, {:?})", self.name, self.state)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Starting,
    /// The agent runs, and its terminal is shown somewhere.
    Attached,
    /// The agent runs, and nobody sees its terminal.
    Detached,
    /// The agent runs without a terminal.
    Running,
    /// The agent has ended and its work is being fetched.
    Ending,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Starting => "starting",
            Self::Attached => "attached",
            Self::Detached => "detached",
            Self::Running => "no terminal",
            Self::Ending => "ending",
        })
    }
}

/// The first message to a session process, from the command that has started it: what it shall do, and on which terminal.
#[derive(Serialize, Deserialize)]
#[serde(bound(deserialize = "T: DeserializeOwned"))]
pub(crate) struct Start<T> {
    pub size: WinSize,
    /// `TERM` and `COLORTERM`.
    pub terminal: Vec<(String, String)>,
    /// Nobody looks at the agent when it starts: the command only waits for that.
    pub detached: bool,
    /// Whether there is a person at a terminal while the session starts.
    pub watched: bool,
    pub request: T,
}

impl Message for Open {
    const KIND: Kind = Kind::Request;
}

impl Message for Control {
    const KIND: Kind = Kind::Request;
}

/// Not a `Reply`, which holds too little for the environment in [`Info`].
impl Message for Event {
    const KIND: Kind = Kind::Request;
}

impl<T: Serialize + DeserializeOwned> Message for Start<T> {
    const KIND: Kind = Kind::Request;
}

/// A frame as bytes, for a queue.
pub(crate) fn encode<M: Message>(message: &M) -> Vec<u8> {
    let mut out = Vec::new();
    // It fails only if the message is too large, and then there is nothing the other side could do with a part of it.
    let _ = frame::send(&mut out, message);
    out
}

/// How long the other process may take to say that it has a connection.
const TAKEN: Duration = Duration::from_secs(10);

/// Passes an open connection on to another process, with one byte, and waits until that has it.
///
/// Until then this process keeps the connection open, too. macOS closes one that is on its way and that nobody else has
/// open; that is what it does with those to a VM.
pub(crate) fn send_stream(to: &UnixStream, stream: &UnixStream) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    let streams = [stream.as_fd()];
    ancillary.push(SendAncillaryMessage::ScmRights(&streams));
    sendmsg(to, &[IoSlice::new(&[0])], &mut ancillary, SendFlags::empty())?;
    let mut to = to;
    to.set_read_timeout(Some(TAKEN))?;
    to.read_exact(&mut [0])
}

/// Receives what [`send_stream`] sends.
pub(crate) fn receive_stream(from: &UnixStream) -> io::Result<UnixStream> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    // macOS has no flag for this, and there it does no harm: nothing is started while the connection is open.
    #[cfg(target_os = "linux")]
    let flags = RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = RecvFlags::empty();
    recvmsg(from, &mut [IoSliceMut::new(&mut [0])], &mut ancillary, flags)?;
    let stream: Option<OwnedFd> = ancillary.drain().find_map(|message| match message {
        RecvAncillaryMessage::ScmRights(mut streams) => streams.next(),
        _ => None,
    });
    let stream = stream.map(UnixStream::from).ok_or(io::ErrorKind::InvalidData)?;
    let mut from = from;
    from.write_all(&[0])?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_is_stable() {
        let size = WinSize { rows: 24, cols: 80 };
        for (op, json) in [
            (Op::Info, r#"{"version":6,"op":"info"}"#),
            (
                Op::Attach { size },
                r#"{"version":6,"op":"attach","size":{"rows":24,"cols":80}}"#,
            ),
            (Op::Dial, r#"{"version":6,"op":"dial"}"#),
            (Op::Stop, r#"{"version":6,"op":"stop"}"#),
        ] {
            let open = Open { version: VERSION, op };
            assert_eq!(serde_json::to_string(&open).expect("encode"), json);
            assert_eq!(serde_json::from_str::<Open>(json).expect("decode"), open);
        }
        let other = r#"{"version":7,"op":"fly","to":"the moon"}"#;
        assert!(serde_json::from_str::<Open>(other).is_err());
        assert_eq!(serde_json::from_str::<AnyOpen>(other).expect("decode").version, 7);
    }

    const GIB: u64 = 1 << 30;

    /// So much CPU time after so much time, in milliseconds.
    fn usage(cpu: u64, at: u64) -> Usage {
        Usage {
            cpu: Duration::from_millis(cpu),
            at: Duration::from_millis(at),
            memory: 2 * GIB + GIB * 6 / 10,
            memory_size: 4 * GIB,
        }
    }

    #[test]
    fn a_vm_takes_a_share_of_the_cpus() {
        let start = usage(10_000, 60_000);
        for (after, want) in [
            (usage(10_000, 60_250), Some("0%")),
            (usage(10_338, 60_250), Some("135%")),
            (usage(10_500, 60_250), Some("200%")),
            // Neither is possible, so nothing can be said about it.
            (usage(10_500, 60_000), None),
            (usage(10_500, 59_000), None),
            (usage(9_000, 60_250), Some("0%")),
        ] {
            assert_eq!(after.cpu_since(&start).as_deref(), want, "{after:?}");
        }
        assert_eq!(start.memory(), "2.6 of 4.0 GiB");
        let empty = Usage { memory: 0, ..start };
        assert_eq!(empty.memory(), "0.0 of 4.0 GiB");
    }

    #[test]
    fn an_open_connection_is_passed_on() {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let (mut near, far) = UnixStream::pair().expect("pair");
        // What is said on it before it has arrived is not lost, even if whoever has said it is gone.
        near.write_all(b"hello").expect("write");
        drop(near);
        let sender = std::thread::spawn(move || {
            send_stream(&ours, &far).expect("send");
            ours
        });
        // Longer than it takes to send, so that the connection is on its way for a while.
        std::thread::sleep(Duration::from_millis(50));
        assert!(!sender.is_finished(), "the sender gives up its copy too early");
        let mut far = receive_stream(&theirs).expect("receive");
        let ours = sender.join().expect("the sender");
        let mut text = String::new();
        far.read_to_string(&mut text).expect("read");
        assert_eq!(text, "hello");

        // A byte with nothing attached.
        (&ours).write_all(&[0]).expect("write");
        assert!(receive_stream(&theirs).is_err());
        drop(ours);
        assert!(receive_stream(&theirs).is_err());
    }
}
