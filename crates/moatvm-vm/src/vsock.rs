//! Firecracker's vsock device: a Unix socket on the host, on which a line of text picks the guest's port.

#![cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the Linux backend has VMs")
)]

use std::io::{self, Read, Write};

/// Asks for a connection to `port` in the guest. Firecracker answers `OK <host port>` once the guest has accepted,
/// and closes the connection if nobody listens there.
pub fn handshake(stream: &mut (impl Read + Write), port: u32) -> io::Result<()> {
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
        let mut byte = [0];
        match stream.read_exact(&mut byte) {
            Err(e) if matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset) => {
                return Err(refused());
            }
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
        handshake(&mut peer, 1024).expect("accepted");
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
            let error = handshake(&mut Peer(answer, Vec::new()), 1).expect_err("refused");
            assert_eq!(error.kind(), kind, "{answer:?}");
        }
    }
}
