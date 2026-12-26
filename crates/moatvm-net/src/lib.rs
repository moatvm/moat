//! How the proxy and the resolver get what the guest sends, without knowing what kind of network the VM has.
//!
//! On Linux these are sockets in the network namespace of the VM. On macOS there is no such namespace, and
//! connections come out of a network stack in another process. They must not take the way over a socket on the
//! host's loopback there: every program on the machine could connect to it, and the proxy would put in the user's
//! credentials for it.
//! The design is in `docs/net.md`.
//!
//! Whatever comes out of these traits was written by the guest and counts as hostile.

mod denial;

use std::future::Future;
use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub use denial::{Counters, Denial};

/// Where connections of the guest arrive. Only the guest may be able to make them.
pub trait Listener: Send + 'static {
    type Connection: AsyncRead + AsyncWrite + Send + Unpin + 'static;

    /// Waits for the next connection. After an error the caller tries again.
    ///
    /// The future can be dropped at any time without losing a connection.
    fn accept(&mut self) -> impl Future<Output = io::Result<Self::Connection>> + Send;
}

/// Where single messages of the guest arrive.
pub trait Datagrams: Send + 'static {
    /// Who has sent a message, and gets the answer.
    type Peer: Send;

    /// Waits for the next message and writes it to `buf`. What does not fit is cut off. Returns its length.
    ///
    /// The future can be dropped at any time without losing a message.
    fn receive(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<(usize, Self::Peer)>> + Send;

    /// Sends an answer, if that is possible without waiting. Otherwise it is lost: a guest that takes nothing must not
    /// hold up the others.
    fn answer(&mut self, message: &[u8], to: Self::Peer);
}

/// Everything that a guest can reach, for those who serve it.
#[derive(Debug)]
pub struct Services<L, D> {
    /// Connections for the proxy, which takes the same on all of them.
    pub web: Vec<L>,
    /// Connections for the resolver.
    pub dns_tcp: L,
    /// Queries for the resolver.
    pub dns_udp: D,
}

impl Listener for TcpListener {
    type Connection = TcpStream;

    async fn accept(&mut self) -> io::Result<TcpStream> {
        let (stream, _) = TcpListener::accept(self).await?;
        let _ = stream.set_nodelay(true); // only costs speed if it fails
        Ok(stream)
    }
}

impl Datagrams for UdpSocket {
    type Peer = SocketAddr;

    async fn receive(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_from(buf).await
    }

    fn answer(&mut self, message: &[u8], to: SocketAddr) {
        let _ = self.try_send_to(message, to);
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn echo(mut listener: impl Listener, mut datagrams: impl Datagrams) {
        let mut connection = listener.accept().await.expect("accept");
        let mut buf = [0; 4];
        connection.read_exact(&mut buf).await.expect("read");
        connection.write_all(&buf).await.expect("write");
        let (len, peer) = datagrams.receive(&mut buf).await.expect("receive");
        datagrams.answer(&buf[..len], peer);
    }

    #[tokio::test]
    async fn sockets_are_sources() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let (to_tcp, to_udp) = (tcp.local_addr().expect("address"), udp.local_addr().expect("address"));
        let server = tokio::spawn(echo(tcp, udp));

        let mut buf = [0; 8];
        let mut stream = TcpStream::connect(to_tcp).await.expect("connect");
        stream.write_all(b"ping").await.expect("write");
        stream.read_exact(&mut buf[..4]).await.expect("read");
        assert_eq!(&buf[..4], b"ping");

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        client.connect(to_udp).await.expect("connect");
        client.send(b"longer").await.expect("send");
        let len = client.recv(&mut buf).await.expect("receive");
        assert_eq!(&buf[..len], b"long", "cut off");
        server.await.expect("server");
    }
}
