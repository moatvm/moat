//! The messages: a few numbers, open files, and a text if something failed. The socket keeps them apart
//! (`SOCK_SEQPACKET`), so a message is there as a whole or not at all.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer, SendAncillaryMessage,
    SendFlags, recvmsg, sendmsg,
};

/// Raise it when a message changes its meaning. It is the first number of every request, and stays that.
const VERSION: u64 = 4;
/// The most files of a message: those in the answer to [`Request::Prepare`].
pub const MAX_FILES: usize = 9;
/// Longer texts are cut off.
const MAX_TEXT: usize = 2000;

const REQUEST: usize = 6;
const ANSWER: usize = 3;

const OTHER_VERSION: &str = "moat-vmd is from another version than moat: install both again";

/// What a session asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Everything a VM needs. The image comes with it.
    Prepare {
        vcpus: u64,
        memory_mib: u64,
        /// For the host name.
        session: u64,
        /// The number of the disk that this VM gets from an earlier one and leaves to a later one. 0 is none.
        kept: u64,
    },
    Boot,
    /// A connection to the vsock device.
    Connect,
    /// What the firewall has stopped.
    Counters,
    /// The end of the VM.
    End,
    /// Removes the copies of images that the user has. It comes instead of [`Request::Prepare`], and nothing after it.
    Forget,
    /// Removes one of the disks that VMs of the user pass on, by its number.
    ForgetKept(u64),
}

/// What it gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Done(u64, u64),
    Failed(String),
    /// The guest does not listen yet, or not any more.
    Refused,
}

/// A request with the files that came with it, or why it is none, in words for the other side.
pub type Received = (Result<Request, &'static str>, Vec<OwnedFd>);

impl Request {
    fn encode(self) -> [u64; REQUEST] {
        match self {
            Self::Prepare {
                vcpus,
                memory_mib,
                session,
                kept,
            } => [VERSION, 1, vcpus, memory_mib, session, kept],
            Self::Boot => [VERSION, 2, 0, 0, 0, 0],
            Self::Connect => [VERSION, 3, 0, 0, 0, 0],
            Self::Counters => [VERSION, 4, 0, 0, 0, 0],
            Self::End => [VERSION, 5, 0, 0, 0, 0],
            Self::Forget => [VERSION, 6, 0, 0, 0, 0],
            Self::ForgetKept(kept) => [VERSION, 7, kept, 0, 0, 0],
        }
    }

    fn decode(words: [u64; REQUEST]) -> Result<Self, &'static str> {
        match words {
            [VERSION, 1, vcpus, memory_mib, session, kept] => Ok(Self::Prepare {
                vcpus,
                memory_mib,
                session,
                kept,
            }),
            [VERSION, 2, 0, 0, 0, 0] => Ok(Self::Boot),
            [VERSION, 3, 0, 0, 0, 0] => Ok(Self::Connect),
            [VERSION, 4, 0, 0, 0, 0] => Ok(Self::Counters),
            [VERSION, 5, 0, 0, 0, 0] => Ok(Self::End),
            [VERSION, 6, 0, 0, 0, 0] => Ok(Self::Forget),
            [VERSION, 7, kept, 0, 0, 0] => Ok(Self::ForgetKept(kept)),
            [VERSION, ..] => Err("moat-vmd does not know this request"),
            _ => Err(OTHER_VERSION),
        }
    }

    pub fn send(self, to: impl AsFd, files: &[BorrowedFd<'_>]) -> io::Result<()> {
        send(to, &bytes(&self.encode()), files)
    }

    /// `None` when the other side has closed the connection.
    pub fn receive(from: impl AsFd) -> io::Result<Option<Received>> {
        // One more than there can be, so that a longer message is noticed.
        let mut buf = [0; REQUEST * 8 + 1];
        let Some((length, files)) = receive(from, &mut buf)? else {
            return Ok(None);
        };
        let request = match numbers(&buf[..length]) {
            Some((words, [])) => Self::decode(words),
            // Another version can have more or fewer numbers, but it is a small number.
            _ => match numbers(&buf[..length]) {
                Some(([version], _)) if version != VERSION && (1..100).contains(&version) => Err(OTHER_VERSION),
                _ => Err("moat-vmd does not know this request"),
            },
        };
        Ok(Some((request, files)))
    }
}

impl Answer {
    pub fn send(&self, to: impl AsFd, files: &[BorrowedFd<'_>]) -> io::Result<()> {
        let (words, text) = match self {
            Self::Done(a, b) => ([0, *a, *b], ""),
            Self::Failed(text) => ([1, 0, 0], text.as_str()),
            Self::Refused => ([2, 0, 0], ""),
        };
        let mut message = bytes(&words);
        message.extend(&text.as_bytes()[..text.len().min(MAX_TEXT)]);
        send(to, &message, files)
    }

    pub fn receive(from: impl AsFd) -> io::Result<(Self, Vec<OwnedFd>)> {
        let mut buf = [0; ANSWER * 8 + MAX_TEXT];
        let (length, files) = receive(from, &mut buf)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "moat-vmd has ended"))?;
        let answer = match numbers(&buf[..length]) {
            Some(([0, a, b], [])) => Self::Done(a, b),
            Some(([1, ..], text)) => Self::Failed(String::from_utf8_lossy(text).into_owned()),
            Some(([2, ..], [])) => Self::Refused,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "moat-vmd makes no sense")),
        };
        Ok((answer, files))
    }
}

fn bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

/// The first `N` numbers, and what comes after them.
fn numbers<const N: usize>(bytes: &[u8]) -> Option<([u64; N], &[u8])> {
    let (head, rest) = bytes.split_at_checked(N * 8)?;
    let mut words = [0; N];
    for (word, bytes) in words.iter_mut().zip(head.as_chunks().0) {
        *word = u64::from_ne_bytes(*bytes);
    }
    Some((words, rest))
}

fn send(to: impl AsFd, message: &[u8], files: &[BorrowedFd<'_>]) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FILES))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !files.is_empty() && !control.push(SendAncillaryMessage::ScmRights(files)) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    sendmsg(to, &[IoSlice::new(message)], &mut control, SendFlags::NOSIGNAL)?;
    Ok(())
}

/// The length of the message and the files that came with it. `None` when the other side has closed the connection; an
/// empty message looks the same. What does not fit is an error.
fn receive(from: impl AsFd, buf: &mut [u8]) -> io::Result<Option<(usize, Vec<OwnedFd>)>> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FILES))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let got = loop {
        match recvmsg(
            &from,
            &mut [IoSliceMut::new(buf)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        ) {
            // The latter comes once, before what the other side has said, if it closed the connection without reading
            // everything.
            Err(rustix::io::Errno::INTR | rustix::io::Errno::CONNRESET) => {}
            other => break other?,
        }
    };
    let mut files = Vec::new();
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(more) = message {
            files.extend(more);
        }
    }
    if got.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "a message is too large"));
    }
    Ok((got.bytes > 0).then_some((got.bytes, files)))
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    use super::*;

    fn pair() -> (OwnedFd, OwnedFd) {
        socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None).expect("a pair of sockets")
    }

    #[test]
    fn messages_arrive_as_they_were_sent() {
        let (ours, theirs) = pair();
        let null = File::open("/dev/null").expect("open");
        let prepare = Request::Prepare {
            vcpus: 2,
            memory_mib: 4096,
            session: 0x3f9a2c,
            kept: u64::MAX,
        };
        for request in [
            prepare,
            Request::Boot,
            Request::Connect,
            Request::Counters,
            Request::End,
            Request::Forget,
            Request::ForgetKept(u64::MAX),
        ] {
            request.send(&ours, &[null.as_fd()]).expect("send");
            let (got, files) = Request::receive(&theirs).expect("receive").expect("a message");
            assert_eq!((got, files.len()), (Ok(request), 1));
        }
        for answer in [
            Answer::Done(1, u64::MAX),
            Answer::Failed("no disk is left".to_owned()),
            Answer::Refused,
        ] {
            answer.send(&theirs, &[null.as_fd(); MAX_FILES]).expect("send");
            let (got, files) = Answer::receive(&ours).expect("receive");
            assert_eq!((got, files.len()), (answer, MAX_FILES));
        }
        Answer::Failed("ä".repeat(MAX_TEXT)).send(&theirs, &[]).expect("send");
        let (long, _) = Answer::receive(&ours).expect("receive");
        assert!(matches!(long, Answer::Failed(text) if text.chars().count() == MAX_TEXT / 2));

        drop(theirs);
        assert!(Answer::receive(&ours).is_err());
        let (ours, theirs) = pair();
        drop(ours);
        assert!(Request::receive(&theirs).expect("receive").is_none());
    }

    #[test]
    fn what_is_no_request_is_refused() {
        let (ours, theirs) = pair();
        for (what, words) in [
            ("another version", &[VERSION + 1, 2, 0, 0, 0, 0][..]),
            ("no version", &[0; 6]),
            ("an unknown operation", &[VERSION, 8, 0, 0, 0, 0]),
            ("no operation", &[VERSION, 0, 0, 0, 0, 0]),
            ("a value that nobody asked for", &[VERSION, 2, 0, 1, 0, 0]),
            ("the copies of somebody else", &[VERSION, 6, 1000, 0, 0, 0]),
            ("the sign-in of somebody else", &[VERSION, 7, 1, 1000, 0, 0]),
            ("too short", &[VERSION, 2, 0, 0, 0]),
        ] {
            send(&ours, &bytes(words), &[]).expect("send");
            let (got, _) = Request::receive(&theirs).expect("receive").expect("a message");
            assert!(got.is_err(), "{what}: {got:?}");
        }
        // The first version with a disk for the sign-in had one number more.
        send(&ours, &bytes(&[VERSION - 1, 1, 2, 4096, 0]), &[]).expect("send");
        let (got, _) = Request::receive(&theirs).expect("receive").expect("a message");
        assert_eq!(got, Err(OTHER_VERSION));
        send(&ours, &[0; 49], &[]).expect("send");
        let (got, _) = Request::receive(&theirs).expect("receive").expect("a message");
        assert!(got.is_err(), "one byte too many");
        send(&ours, &[0; 1000], &[]).expect("send");
        assert!(Request::receive(&theirs).is_err(), "far too long");
    }

    /// The kernel closes the ones for which there is no room.
    #[test]
    fn too_many_files_are_refused() {
        let (ours, theirs) = pair();
        let null = File::open("/dev/null").expect("open");
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(100))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let files = [null.as_fd(); 100];
        assert!(control.push(SendAncillaryMessage::ScmRights(&files)));
        let request = bytes(&Request::Boot.encode());
        sendmsg(&ours, &[IoSlice::new(&request)], &mut control, SendFlags::empty()).expect("send");
        assert!(Request::receive(&theirs).is_err());
    }
}
