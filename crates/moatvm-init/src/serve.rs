//! Answers the host: one thread and one operation per connection (`docs/proto.md`).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use moatvm_proto::frame;
use moatvm_proto::{Error, Reply, Request, VERSION, tunnel};

use crate::log;
use crate::processes::Processes;
use crate::resolve::Program;
use crate::{clock, exec, files};

/// How long a server on the guest's loopback may take to accept.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
/// How long the host has to read the reply to `shutdown` before the VM goes away.
const LAST_WORDS: Duration = Duration::from_secs(1);

/// What the connections share.
pub struct Server {
    pub processes: Arc<Processes>,
    pub hostname: String,
    /// Microseconds since the kernel started, for [`Reply::Hello`].
    pub started_us: u64,
    pub ready_us: u64,
    /// Ends the VM after a grace period.
    pub shutdown: Box<dyn Fn(Duration) + Send + Sync>,
}

impl Server {
    /// Serves connections for ever. `accept` returns only connections from the host.
    pub fn run(self: &Arc<Self>, mut accept: impl FnMut() -> io::Result<UnixStream>) -> ! {
        loop {
            let result = accept().and_then(|stream| {
                let server = Arc::clone(self);
                thread::Builder::new().spawn(move || match server.serve(&stream) {
                    Err(err) if !host_left(&err) => log!("connection: {err}"),
                    _ => {}
                })
            });
            if let Err(err) = result {
                log!("accept: {err}");
                // It may last, such as too many open files. Do not spin.
                thread::sleep(Duration::from_millis(100));
            }
        }
    }

    fn serve(&self, stream: &UnixStream) -> Result<(), Error> {
        let reply = match frame::receive(stream)? {
            Request::Hello => Reply::Hello {
                version: VERSION,
                started_us: self.started_us,
                ready_us: self.ready_us,
            },
            Request::Exec(exec) => {
                let tty = exec.tty;
                match Program::resolve(Path::new("/"), exec, &self.hostname) {
                    Ok(program) => return exec::serve(stream, &self.processes, &program, tty),
                    Err(message) => Reply::Error { message },
                }
            }
            Request::Signal { process, signal } => reply(self.processes.signal(process, signal)),
            Request::Resize { process, size } => reply(self.processes.resize(process, size)),
            Request::PutFile { path, mode, user } => return files::put(stream, &path, mode, &user),
            Request::GetFile { path } => return files::get(stream, &path),
            Request::Connect { port } => match connect(port) {
                Ok(tcp) => {
                    frame::send(stream, &Reply::Ok)?;
                    // It ends with an error whenever one side hangs up early, which is normal.
                    let _ = tunnel::splice(stream, &tcp);
                    return Ok(());
                }
                Err(err) => reply(Err(format!("port {port}: {err}"))),
            },
            Request::SetClock { unix_ms } => reply(clock::catch_up(unix_ms)),
            Request::Shutdown { grace_ms } => {
                frame::send(stream, &Reply::Ok)?;
                // The host closes the connection when it has the reply.
                stream.set_read_timeout(Some(LAST_WORDS))?;
                let _ = frame::read(stream);
                (self.shutdown)(Duration::from_millis(grace_ms.into()));
                return Ok(());
            }
        };
        frame::send(stream, &reply)
    }
}

/// The host may close a connection whenever it likes. That is not worth a line on the console.
fn host_left(err: &Error) -> bool {
    match err {
        Error::Closed => true,
        Error::Io(err) => matches!(err.kind(), io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset),
        _ => false,
    }
}

fn reply(result: Result<(), String>) -> Reply {
    match result {
        Ok(()) => Reply::Ok,
        Err(message) => Reply::Error { message },
    }
}

/// Development servers listen on 127.0.0.1, on ::1 or on both.
fn connect(port: u16) -> io::Result<TcpStream> {
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&v4, CONNECT_TIMEOUT)
        .or_else(|err| TcpStream::connect_timeout(&v6, CONNECT_TIMEOUT).map_err(|_| err))
}
