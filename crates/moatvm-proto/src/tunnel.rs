//! Copies bytes between a framed connection and a TCP socket. Host and guest use the same code.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::net::UnixStream;
use std::thread;

use crate::Error;
use crate::frame::{self, Kind, MAX_DATA};

/// Copies in both directions until both are done. If one fails, both sockets are closed.
///
/// Each direction ends by itself: a client may finish its request before it reads the answer.
pub fn splice(framed: &UnixStream, tcp: &TcpStream) -> Result<(), Error> {
    let or_close = |result: Result<(), Error>| {
        if result.is_err() {
            let _ = tcp.shutdown(Shutdown::Both);
            let _ = framed.shutdown(Shutdown::Both);
        }
        result
    };
    thread::scope(|scope| {
        // In the guest an attacker can use up all threads. Then this must not panic.
        let out = match thread::Builder::new().spawn_scoped(scope, || or_close(to_frames(tcp, framed))) {
            Ok(out) => out,
            Err(err) => return or_close(Err(err.into())),
        };
        let back = or_close(from_frames(framed, tcp));
        let out = out.join().unwrap_or(Err(Error::Closed));
        back.and(out)
    })
}

fn to_frames(mut from: impl Read, to: &UnixStream) -> Result<(), Error> {
    let mut buf = vec![0; MAX_DATA];
    loop {
        match from.read(&mut buf) {
            Ok(0) => return frame::write(to, Kind::Eof, &[]),
            Ok(n) => frame::write(to, Kind::Data, &buf[..n])?,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
}

fn from_frames(from: &UnixStream, mut to: &TcpStream) -> Result<(), Error> {
    loop {
        let frame = frame::read(from)?.ok_or(Error::Closed)?;
        match frame.kind {
            Kind::Data => to.write_all(&frame.payload)?,
            Kind::Eof => {
                // Fails if the other side is gone already, which the other direction notices.
                let _ = to.shutdown(Shutdown::Write);
                return Ok(());
            }
            kind => return Err(Error::Unexpected(kind)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
        let client = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        (client, listener.accept().expect("accept").0)
    }

    #[test]
    fn a_request_finished_early_still_gets_its_answer() {
        // client <-tcp-> splice <-frames-> splice <-tcp-> server
        let (mut client, host) = tcp_pair();
        let (guest, mut server) = tcp_pair();
        let (a, b) = UnixStream::pair().expect("pair");
        thread::scope(|scope| {
            let one = scope.spawn(move || splice(&a, &host));
            let two = scope.spawn(move || splice(&b, &guest));
            let body = vec![7; 300_000];
            let sent = body.clone();
            scope.spawn(move || {
                client.write_all(&sent).expect("send");
                client.shutdown(Shutdown::Write).expect("finish");
                let mut answer = String::new();
                client.read_to_string(&mut answer).expect("answer");
                assert_eq!(answer, "300000");
            });
            let mut got = Vec::new();
            server.read_to_end(&mut got).expect("request");
            assert!(got == body);
            write!(server, "{}", got.len()).expect("answer");
            drop(server);
            one.join().expect("no panic").expect("host side");
            two.join().expect("no panic").expect("guest side");
        });
    }

    #[test]
    fn a_broken_connection_closes_the_socket() {
        let (mut client, host) = tcp_pair();
        let (a, b) = UnixStream::pair().expect("pair");
        thread::scope(|scope| {
            let side = scope.spawn(move || splice(&a, &host));
            drop(b);
            assert_eq!(client.read(&mut [0; 1]).expect("closed"), 0);
            assert!(side.join().expect("no panic").is_err());
        });
    }
}
