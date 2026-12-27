//! Connections to the outside. This is the only place in Moat that opens any.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use moatvm_policy::HostName;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::Error;
use crate::body::{NoStall, RequestBody};
use crate::guard::{Network, is_public, local_networks};

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// For each address: a host can have one that does not answer, for example IPv6 in a network without it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a destination may take nothing of a request.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);

/// What is kept of a response that the guest does not read, and the longest head of one. The guest can have some
/// thousands of these connections, and by default hyper keeps more than 400 KiB for each.
const MAX_BUFFER: usize = 64 * 1024;

/// Why a request did not get to its destination.
#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub reason: String,
    /// If the proxy refuses to go there. For the log only: it names an address of an internal network, which is none of
    /// the guest's business.
    pub detail: Option<String>,
}

impl From<String> for Failure {
    fn from(reason: String) -> Self {
        Self { reason, detail: None }
    }
}

pub struct Upstream {
    tls: TlsConnector,
    /// Where tests send a host instead of resolving it, past the check of the address.
    #[cfg(test)]
    pub routes: std::collections::HashMap<HostName, SocketAddr>,
}

/// A connection to a host over which requests can be sent one after the other.
pub struct Connection {
    pub host: HostName,
    pub sender: SendRequest<RequestBody>,
    driver: JoinHandle<()>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

impl Upstream {
    /// Trusts `roots`, or the certificate authorities of the host's system if there are none.
    pub fn new(provider: Arc<CryptoProvider>, roots: Option<RootCertStore>) -> Result<Self, Error> {
        let roots = roots.unwrap_or_else(|| {
            let mut roots = RootCertStore::empty();
            // Stores of systems contain certificates that cannot be parsed; the others still count.
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            roots
        });
        if roots.is_empty() {
            return Err(Error::NoRoots);
        }
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(Error::Tls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls: TlsConnector::from(Arc::new(config)),
            #[cfg(test)]
            routes: std::collections::HashMap::new(),
        })
    }

    /// Resolves `host`, connects to a public address of it and, if `encrypted`, checks its certificate. The error is
    /// for the agent and the log.
    pub async fn connect(&self, host: &HostName, encrypted: bool) -> Result<Connection, Failure> {
        let tcp = self.dial(host, if encrypted { 443 } else { 80 }).await?;
        let _ = tcp.set_nodelay(true); // only costs speed if it fails
        let stream: Box<dyn Stream> = if encrypted {
            let name =
                ServerName::try_from(host.as_str().to_owned()).map_err(|_| format!("{host} cannot be in SNI"))?;
            let handshake = timeout(HANDSHAKE_TIMEOUT, self.tls.connect(name, tcp)).await;
            Box::new(flatten(handshake).map_err(|err| format!("TLS with {host}: {err}"))?)
        } else {
            Box::new(tcp)
        };
        let (sender, connection) = http1::Builder::new()
            .max_buf_size(MAX_BUFFER)
            .handshake(TokioIo::new(NoStall::new(stream, STALL_TIMEOUT)))
            .await
            .map_err(|err| format!("HTTP with {host}: {err}"))?;
        let driver = tokio::spawn(async move {
            let _ = connection.await; // errors reach whoever waits for the response
        });
        Ok(Connection {
            host: host.clone(),
            sender,
            driver,
        })
    }

    async fn dial(&self, host: &HostName, port: u16) -> Result<TcpStream, Failure> {
        #[cfg(test)]
        if let Some(addr) = self.routes.get(host) {
            return TcpStream::connect(addr).await.map_err(|err| err.to_string().into());
        }
        let addrs = flatten(timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host.as_str(), port))).await)
            .map_err(|err| format!("resolving {host}: {err}"))?;
        // Asked every time, because a laptop changes networks. Without an answer, better no connection.
        let local = local_networks().map_err(|err| format!("listing the networks of this machine: {err}"))?;
        dial_public(host, addrs, &local).await
    }
}

/// Connects to the first address that is public, not in one of the `local` networks, and answers. The name
/// is not resolved again, so an answer that changes in between (DNS rebinding) makes no difference.
async fn dial_public(
    host: &HostName,
    addrs: impl Iterator<Item = SocketAddr>,
    local: &[Network],
) -> Result<TcpStream, Failure> {
    let refuse = |addr: SocketAddr, what| {
        Some(Failure {
            reason: format!("{host} has no address on the public internet"),
            detail: Some(format!("{host} resolves to {}, {what}", addr.ip())),
        })
    };
    let mut refused = None;
    let mut failed = None;
    for addr in addrs {
        if !is_public(addr.ip()) {
            refused = refuse(addr, "which is not a public address");
            continue;
        }
        if local.iter().any(|network| network.contains(addr.ip())) {
            refused = refuse(addr, "an address in a network of this machine");
            continue;
        }
        match flatten(timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await) {
            // Connected to itself: one of the host's own addresses, where services listen that are not for the agent.
            Ok(tcp) if is_own_address(&tcp) => {
                refused = refuse(addr, "an address of this machine");
            }
            Ok(tcp) => return Ok(tcp),
            Err(err) => failed = Some(format!("connecting to {host}: {err}").into()),
        }
    }
    Err(refused
        .or(failed)
        .unwrap_or_else(|| format!("{host} has no address").into()))
}

fn is_own_address(tcp: &TcpStream) -> bool {
    match (tcp.local_addr(), tcp.peer_addr()) {
        (Ok(local), Ok(peer)) => local.ip() == peer.ip(),
        _ => true, // better no connection than an unknown one
    }
}

fn flatten<T>(result: Result<io::Result<T>, tokio::time::error::Elapsed>) -> io::Result<T> {
    result.unwrap_or_else(|elapsed| Err(elapsed.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refuses_addresses_that_are_not_public() {
        // Something listens there, so without the check the connection would come about.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let host = HostName::parse("rebind.example.com").expect("host");
        let err = dial_public(&host, [addr].into_iter(), &[]).await.expect_err("refused");
        assert_eq!(
            err.detail.as_deref(),
            Some("rebind.example.com resolves to 127.0.0.1, which is not a public address")
        );
        assert_eq!(
            err.reason, "rebind.example.com has no address on the public internet",
            "the guest does not learn the address"
        );

        // A public address, but of a neighbor in the LAN.
        let nas = "[2a02:8070:1:2300::a]:443".parse().expect("address");
        let local = [Network::around("2a02:8070:1:2300::5".parse().expect("address"), 64)];
        let err = dial_public(&host, [nas].into_iter(), &local)
            .await
            .expect_err("refused");
        assert_eq!(
            err.detail.as_deref(),
            Some("rebind.example.com resolves to 2a02:8070:1:2300::a, an address in a network of this machine")
        );
        assert!(!err.reason.contains("2a02"), "{}", err.reason);

        let err = dial_public(&host, [].into_iter(), &[])
            .await
            .expect_err("nothing to connect to");
        assert_eq!(err, Failure::from("rebind.example.com has no address".to_owned()));

        let own = TcpStream::connect(addr).await.expect("connect");
        assert!(is_own_address(&own));
    }
}
