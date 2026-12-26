//! Plays the agent in `tests/microvm.rs`: from inside the VM it tries to reach `moat-init` and the host over vsock.
//!
//! Prints one line per attempt: the context id, the port and what came of it.

#![allow(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]

#[cfg(target_os = "linux")]
fn main() {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use moatvm_proto::{PORT, Request, frame};
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, VsockAddr, connect, socket};

    // The hypervisor, loopback, the host, the VM itself.
    for cid in [0, 1, 2, 3] {
        for port in [PORT, 1, 22] {
            let fd = socket(AddressFamily::Vsock, SockType::Stream, SockFlag::empty(), None).expect("socket");
            let outcome = match connect(fd.as_raw_fd(), &VsockAddr::new(cid, port)) {
                Err(err) => format!("no connection: {err}"),
                Ok(()) => {
                    let mut stream = UnixStream::from(fd);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = frame::send(&stream, &Request::Hello);
                    match stream.read(&mut [0; 1]) {
                        Ok(1) => "ANSWERED".to_owned(),
                        other => format!("no answer: {other:?}"),
                    }
                }
            };
            println!("{cid}:{port} {outcome}");
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {}
