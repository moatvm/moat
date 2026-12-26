//! Firecracker's vsock device: a Unix socket on the host, on which a line of text picks the guest's port.

#![cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the Linux backend has VMs")
)]

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// How long Firecracker and the guest have to accept a connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// Goes on from a fresh connection to Firecracker's vsock device ([`crate::Vm::connect_device`]) to `port` in the guest.
/// Fails like [`crate::Vm::connect`], which does both.
pub fn connect(mut device: UnixStream, port: u32) -> io::Result<UnixStream> {
    let limit = Some(CONNECT_TIMEOUT);
    device.set_read_timeout(limit)?;
    device.set_write_timeout(limit)?;
    handshake(&mut device, port, Instant::now() + CONNECT_TIMEOUT)?;
    device.set_read_timeout(None)?;
    device.set_write_timeout(None)?;
    Ok(device)
}

/// Asks for a connection to `port` in the guest. Firecracker answers `OK <host port>` once the guest has accepted,
/// and closes the connection if nobody listens there. An answer that is not complete at `deadline` is an error; the
/// stream's own timeouts bound each read.
pub fn handshake(stream: &mut (impl Read + Write), port: u32, deadline: Instant) -> io::Result<()> {
    let refused = || {
        io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("nothing listens on vsock port {port}"),
        )
    };
    stream.write_all(format!("CONNECT {port}\n").as_bytes())?;
    // One byte at a time: what follows the line belongs to the caller.
    let mut line = Vec::new();
    while line.len() < 32 {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut byte = [0];
        match stream.read_exact(&mut byte) {
            Err(e) if matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset) => {
                return Err(refused());
            }
            // What a read timeout of a socket looks like.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(io::ErrorKind::TimedOut.into()),
            other => other?,
        }
        if byte == *b"\n" {
            return if line.starts_with(b"OK ") {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected answer on the vsock socket",
                ))
            };
        }
        line.push(byte[0]);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "endless answer on the vsock socket",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Peer<'a>(&'a [u8], Vec<u8>);

    impl Read for Peer<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for Peer<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.1.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn answers() {
        let mut peer = Peer(b"OK 1073741824\nhello", Vec::new());
        let later = Instant::now() + Duration::from_secs(60);
        handshake(&mut peer, 1024, later).expect("accepted");
        assert_eq!(peer.1, b"CONNECT 1024\n");
        assert_eq!(
            peer.0, b"hello",
            "what the guest sends after the answer is the caller's"
        );

        for (answer, kind) in [
            (&b""[..], io::ErrorKind::ConnectionRefused),
            (b"OK 107", io::ErrorKind::ConnectionRefused),
            (b"no\n", io::ErrorKind::InvalidData),
            (&[b'O'; 100], io::ErrorKind::InvalidData),
        ] {
            let error = handshake(&mut Peer(answer, Vec::new()), 1, later).expect_err("refused");
            assert_eq!(error.kind(), kind, "{answer:?}");
        }
        let error = handshake(&mut Peer(b"OK 1\n", Vec::new()), 1, Instant::now()).expect_err("too late");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn no_answer() {
        let (mut stream, _peer) = UnixStream::pair().expect("a pair of sockets");
        let limit = Duration::from_millis(20);
        stream.set_read_timeout(Some(limit)).expect("set a timeout");
        let error = handshake(&mut stream, 1, Instant::now() + limit).expect_err("no answer");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
