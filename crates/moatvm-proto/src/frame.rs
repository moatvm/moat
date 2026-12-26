//! Frames: a type byte, a big-endian `u32` length, the payload.

use std::io::{self, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Error, Exit, Reply, Request};

/// The most bytes one [`Kind::Data`] or [`Kind::Stderr`] frame holds.
pub const MAX_DATA: usize = 64 << 10;

const HEADER: usize = 5;

/// What a frame holds. The values are part of the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Host to guest, JSON [`Request`]: the first frame of every connection.
    Request = 1,
    /// Guest to host, JSON [`Reply`].
    Reply = 2,
    /// Bytes of a stream; never empty.
    Data = 3,
    /// Bytes a program wrote to standard error; never empty.
    Stderr = 4,
    /// The sender is done with its stream.
    Eof = 5,
    /// Guest to host, JSON [`Exit`]: how a program ended.
    Exit = 6,
    /// Guest to host, a big-endian `u32` over 0: so many more bytes of input the host may send to a program.
    Credit = 7,
}

impl Kind {
    fn from_byte(byte: u8) -> Option<Self> {
        [
            Self::Request,
            Self::Reply,
            Self::Data,
            Self::Stderr,
            Self::Eof,
            Self::Exit,
            Self::Credit,
        ]
        .into_iter()
        .find(|kind| *kind as u8 == byte)
    }

    /// The most bytes the payload may have.
    fn limit(self) -> usize {
        match self {
            Self::Request => 1 << 20,
            Self::Reply => 64 << 10,
            Self::Data | Self::Stderr => MAX_DATA,
            Self::Eof => 0,
            Self::Exit => 1 << 10,
            Self::Credit => 4,
        }
    }

    fn check_len(self, len: usize) -> Result<(), Error> {
        if len > self.limit() {
            return Err(Error::TooLarge { kind: self, len });
        }
        // Without this a guest could keep the host busy with frames that never reach any limit in bytes.
        if len == 0 && matches!(self, Self::Data | Self::Stderr) {
            return Err(Error::Malformed(self));
        }
        Ok(())
    }
}

/// One frame as it was read.
#[derive(Debug)]
pub struct Frame {
    pub kind: Kind,
    pub payload: Vec<u8>,
}

/// Writes one frame, with a single `write_all`.
pub fn write(mut w: impl Write, kind: Kind, payload: &[u8]) -> Result<(), Error> {
    kind.check_len(payload.len())?;
    let len = u32::try_from(payload.len()).map_err(|_| Error::TooLarge {
        kind,
        len: payload.len(),
    })?;
    let mut frame = Vec::with_capacity(HEADER + payload.len());
    frame.push(kind as u8);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    w.write_all(&frame)?;
    Ok(())
}

/// Reads one frame, or returns `None` if the stream ended before it.
pub fn read(mut r: impl Read) -> Result<Option<Frame>, Error> {
    let mut header = [0; HEADER];
    let mut have = 0;
    while have < HEADER {
        match r.read(&mut header[have..]) {
            Ok(0) if have == 0 => return Ok(None),
            Ok(0) => return Err(Error::Closed),
            Ok(n) => have += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    let [kind, len @ ..] = header;
    let kind = Kind::from_byte(kind).ok_or(Error::UnknownKind(kind))?;
    let len = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);
    kind.check_len(len)?;
    let mut payload = vec![0; len];
    r.read_exact(&mut payload).map_err(|err| match err.kind() {
        io::ErrorKind::UnexpectedEof => Error::Closed,
        _ => err.into(),
    })?;
    Ok(Some(Frame { kind, payload }))
}

/// Allows the host to send `bytes` more of input, which is not 0.
pub fn send_credit(w: impl Write, bytes: u32) -> Result<(), Error> {
    write(w, Kind::Credit, &bytes.to_be_bytes())
}

/// Decodes a [`Kind::Credit`] frame.
pub fn decode_credit(frame: &Frame) -> Result<u32, Error> {
    match <[u8; 4]>::try_from(&frame.payload[..]).map(u32::from_be_bytes) {
        Ok(bytes) if bytes > 0 && frame.kind == Kind::Credit => Ok(bytes),
        _ => Err(Error::Malformed(Kind::Credit)),
    }
}

/// A control message and the type of frame it travels in.
pub trait Message: Serialize + DeserializeOwned {
    const KIND: Kind;
}

impl Message for Request {
    const KIND: Kind = Kind::Request;
}

impl Message for Reply {
    const KIND: Kind = Kind::Reply;
}

impl Message for Exit {
    const KIND: Kind = Kind::Exit;
}

/// Writes a control message as one frame.
pub fn send<M: Message>(w: impl Write, message: &M) -> Result<(), Error> {
    let payload = serde_json::to_vec(message).map_err(|_| Error::Malformed(M::KIND))?;
    write(w, M::KIND, &payload)
}

/// Decodes the control message in `frame`, which has to be of its type.
pub fn decode<M: Message>(frame: &Frame) -> Result<M, Error> {
    if frame.kind != M::KIND {
        return Err(Error::Unexpected(frame.kind));
    }
    serde_json::from_slice(&frame.payload).map_err(|_| Error::Malformed(M::KIND))
}

/// Reads the next frame, which has to be this control message.
pub fn receive<M: Message>(r: impl Read) -> Result<M, Error> {
    decode(&read(r)?.ok_or(Error::Closed)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(kind: u8, len: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn frames_survive_the_round_trip() {
        let mut buf = Vec::new();
        write(&mut buf, Kind::Data, b"hello").expect("write");
        write(&mut buf, Kind::Eof, b"").expect("write");
        assert_eq!(buf, [&raw(3, 5, b"hello")[..], &raw(5, 0, b"")].concat());

        let mut r = &buf[..];
        let frame = read(&mut r).expect("read").expect("a frame");
        assert_eq!((frame.kind, &frame.payload[..]), (Kind::Data, &b"hello"[..]));
        assert_eq!(read(&mut r).expect("read").expect("a frame").kind, Kind::Eof);
        assert!(read(&mut r).expect("clean end").is_none());
    }

    #[test]
    fn bad_frames_are_refused() {
        #[rustfmt::skip]
        let cases: [(&str, Vec<u8>, &str); 9] = [
            ("cut header", vec![3, 0, 0], "the guest closed the connection"),
            ("cut payload", raw(3, 5, b"he"), "the guest closed the connection"),
            ("type 0", raw(0, 0, b""), "unknown frame type 0"),
            ("unknown type", raw(8, 0, b""), "unknown frame type 8"),
            ("huge length", raw(3, u32::MAX, b""), "Data frame of 4294967295 bytes is too large"),
            ("one over the limit", raw(2, (64 << 10) + 1, b""), "Reply frame of 65537 bytes is too large"),
            ("Eof with a payload", raw(5, 1, b"x"), "Eof frame of 1 bytes is too large"),
            ("empty Data", raw(3, 0, b""), "malformed Data frame"),
            ("empty Stderr", raw(4, 0, b""), "malformed Stderr frame"),
        ];
        for (name, bytes, want) in cases {
            let err = read(&bytes[..]).expect_err(name);
            assert_eq!(err.to_string(), want, "{name}");
        }
    }

    #[test]
    fn no_input_makes_the_reader_panic() {
        // Every type, with lengths around the interesting values, and payloads that are not JSON.
        for kind in 0..=u8::MAX {
            for len in [0, 1, 2, 1 << 10, 64 << 10, (64 << 10) + 1, 1 << 20, u32::MAX] {
                for fill in [0, b'{', b'[', b'"', 0xff] {
                    let bytes = raw(kind, len, &vec![fill; len.min(1 << 16) as usize]);
                    if let Ok(Some(frame)) = read(&bytes[..]) {
                        assert!(decode::<Reply>(&frame).is_err());
                        assert!(decode::<Exit>(&frame).is_err());
                        assert!(decode::<Request>(&frame).is_err());
                        let _ = decode_credit(&frame);
                    }
                }
            }
        }
    }

    #[test]
    fn too_much_is_not_written_either() {
        let mut out = Vec::new();
        assert!(matches!(
            write(&mut out, Kind::Data, &vec![0; MAX_DATA + 1]),
            Err(Error::TooLarge { .. })
        ));
        assert!(out.is_empty());
    }
}
