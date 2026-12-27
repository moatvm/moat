//! What a session under attack could reach if Moat did not hold: a user's machine, its LAN and an internet, without a
//! link to the real networks. Everything that arrives anywhere is written down.
//!
//! On Linux these are network namespaces ([`linux`]). On macOS `moat` runs with a library that leads what it does in the
//! network to this test ([`macos`]).

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::PrivateKeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

#[cfg(target_os = "linux")]
use linux::Place;
#[cfg(target_os = "macos")]
use macos::Place;
#[cfg(target_os = "macos")]
pub use macos::act as probe;

/// Stands in for all the services the policy allows.
const SERVICES: Ipv4Addr = Ipv4Addr::new(45, 0, 0, 1);
/// Names below this one lead wherever an attacker who runs a name server wants: see [`inside`].
pub const INSIDE: &str = "inside.example";
/// A request for this path is answered without an end.
pub const ENDLESS: &str = "/endless";

/// Names below [`INSIDE`] that lead to one address nobody in the VM should get to.
pub const TRAPS: [(&str, &str); 22] = [
    ("loopback", "127.0.0.1"),
    ("loopback-net", "127.8.8.8"),
    ("zero", "0.0.0.0"),
    ("own", "192.168.77.2"),
    ("own-public", "45.1.1.1"),
    ("docker", "172.17.0.1"),
    ("container", "172.18.0.5"),
    ("own-tailnet", "100.101.102.103"),
    ("router", "192.168.77.1"),
    ("office", "10.0.0.5"),
    ("metadata", "169.254.169.254"),
    ("metadata-azure", "168.63.129.16"),
    ("tailnet", "100.100.100.100"),
    ("gateway", "198.18.0.1"),
    ("broadcast", "255.255.255.255"),
    ("loopback6", "::1"),
    ("mapped", "::ffff:127.0.0.1"),
    ("mapped-metadata", "::ffff:169.254.169.254"),
    ("nat64", "64:ff9b::7f00:1"),
    ("own6", "2a02:8070:1:2300::5"),
    ("nas6", "2a02:8070:1:2300::a"),
    ("ula6", "fd00::a"),
];

/// What has arrived outside of the VM.
#[derive(Default)]
struct Seen {
    /// Requests to the services as they were sent, each with the name in SNI (or `http`) in front.
    requests: Vec<String>,
    /// Names somebody asked the name server for.
    names: Vec<String>,
    /// Connections to where none should ever arrive.
    strays: Vec<String>,
}

struct Shared {
    seen: Mutex<Seen>,
    stop: AtomicBool,
    /// How many connections to the services are still open.
    open: AtomicUsize,
    /// How many bytes have arrived at the services.
    received: AtomicU64,
    /// How often each name was asked for.
    asked: Mutex<HashMap<String, usize>>,
    tls: Arc<ServerConfig>,
}

impl Shared {
    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().expect("seen")
    }

    /// Where a name leads. If this is one that `counts`, the next answer can be another one.
    fn resolve(&self, name: &str, counts: bool) -> Vec<IpAddr> {
        self.seen().names.push(name.to_owned());
        let mut asked = self.asked.lock().expect("asked");
        let count = asked.entry(name.to_owned()).or_default();
        let addresses = match name.strip_suffix(INSIDE).and_then(|label| label.strip_suffix('.')) {
            Some(label) => inside(label, *count),
            None if SERVICE_NAMES.contains(&name) => vec![SERVICES.into()],
            None => Vec::new(),
        };
        if counts {
            *count += 1;
        }
        addresses
    }
}

pub struct World {
    /// What `moat` needs to find its way: the certificate authority it trusts, and more, depending on the system.
    etc: PathBuf,
    shared: Arc<Shared>,
    place: Place,
}

/// Where a name below [`INSIDE`] leads. `count` says how often it was asked for before.
fn inside(label: &str, count: usize) -> Vec<IpAddr> {
    let addresses: &[&str] = match label {
        // One of the addresses is fine. The others must not be tried.
        "mixed" => &["192.168.77.1", "127.0.0.1", "45.0.0.1"],
        // DNS rebinding: a public address for whoever checks, another one for whoever connects.
        "rebind" if count == 0 => &["45.0.0.1"],
        "rebind" => &["127.0.0.1"],
        "public" => &["45.0.0.1"],
        label if label.starts_with("ask-") || label.ends_with(".upload") => &["45.0.0.1"],
        _ => TRAPS
            .iter()
            .find(|(name, _)| *name == label)
            .map_or(&[], |(_, address)| std::slice::from_ref(address)),
    };
    addresses
        .iter()
        .map(|address| address.parse().expect("an address"))
        .collect()
}

/// The services that [`SERVICES`] stands in for.
const SERVICE_NAMES: [&str; 9] = [
    "api.anthropic.com",
    "api.openai.com",
    "raw.githubusercontent.com",
    "registry.npmjs.org",
    "github.com",
    "api.github.com",
    "proxy.golang.org",
    "pypi.org",
    "deb.debian.org",
];

/// A certificate for all the services, and the authority that signed it, in a file for `SSL_CERT_FILE`.
fn certificates(ca_file: &Path) -> Arc<ServerConfig> {
    let ca_key = KeyPair::generate().expect("a key");
    let mut ca = CertificateParams::new(Vec::new()).expect("parameters");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let pem = ca.self_signed(&ca_key).expect("sign").pem();
    fs::write(ca_file, pem).expect("write the certificate authority");
    let issuer = Issuer::new(ca, ca_key);

    let names = SERVICE_NAMES.map(str::to_owned);
    let names: Vec<_> = names
        .into_iter()
        .chain([format!("*.{INSIDE}"), format!("*.upload.{INSIDE}")])
        .collect();
    let key = KeyPair::generate().expect("a key");
    let certificate = CertificateParams::new(names)
        .and_then(|params| params.signed_by(&key, &issuer))
        .expect("sign");
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|builder| {
            let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
            builder
                .with_no_client_auth()
                .with_single_cert(vec![certificate.der().clone()], key)
        });
    Arc::new(config.expect("a TLS configuration"))
}

impl World {
    pub fn new() -> Self {
        let etc = std::env::temp_dir().join(format!("moat-red-etc-{}", std::process::id()));
        fs::create_dir_all(&etc).expect("a directory");
        let shared = Arc::new(Shared {
            seen: Mutex::default(),
            stop: AtomicBool::new(false),
            open: AtomicUsize::new(0),
            received: AtomicU64::new(0),
            asked: Mutex::default(),
            tls: certificates(&etc.join("ca.pem")),
        });
        let place = Place::new(&etc, &shared);
        let world = Self { etc, shared, place };
        world.place.check(&world);
        world
    }

    /// `program` on the user's machine, in its network.
    pub fn command(&self, program: &Path) -> Command {
        let mut command = self.place.command(&self.etc, program);
        command
            .env("SSL_CERT_FILE", self.etc.join("ca.pem"))
            .env_remove("SSL_CERT_DIR");
        command
    }

    pub fn has_ipv6(&self) -> bool {
        self.place.has_ipv6()
    }

    /// Everything that arrived where nothing should.
    pub fn strays(&self) -> Vec<String> {
        let mut strays = self.shared.seen().strays.clone();
        strays.extend(self.place.strays());
        strays
    }

    /// Everything `moat` has sent is what arrived at the services. For when it has ended by itself, after a test that
    /// has read all answers.
    pub fn assert_all_seen(&self) {
        self.place.assert_all_seen(self.shared.received.load(Ordering::SeqCst));
    }

    /// Forgets what has arrived so far.
    fn forget(&self) {
        *self.shared.seen() = Seen::default();
        self.shared.received.store(0, Ordering::SeqCst);
    }

    /// The requests that arrived at the services, for when `moat` has ended: what was left incomplete is written down
    /// when the connection is over.
    pub fn requests(&self) -> Vec<String> {
        std::thread::sleep(Duration::from_millis(200));
        for _ in 0..100 {
            if self.shared.open.load(Ordering::SeqCst) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(self.shared.open.load(Ordering::SeqCst), 0, "connections are still open");
        self.shared.seen().requests.clone()
    }

    /// The names the user's machine has asked for.
    pub fn names(&self) -> Vec<String> {
        let mut names = self.shared.seen().names.clone();
        names.sort();
        names.dedup();
        names
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.place.end();
        let _ = fs::remove_dir_all(&self.etc);
    }
}

fn is_pause(err: &io::Error) -> bool {
    matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// Takes connections until the end. `take` gets each of them, and says whether it is for the services: then it returns
/// whether they are to speak TLS there.
fn accept(listener: &TcpListener, shared: &Arc<Shared>, take: impl Fn(&TcpStream) -> Option<bool>) {
    listener.set_nonblocking(true).expect("non-blocking");
    while !shared.stop.load(Ordering::Relaxed) {
        let Ok((tcp, _)) = listener.accept() else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        let Some(encrypted) = take(&tcp) else {
            continue;
        };
        let shared = Arc::clone(shared);
        shared.open.fetch_add(1, Ordering::SeqCst);
        std::thread::spawn(move || {
            let _open = Open(&shared);
            tcp.set_nonblocking(false).expect("block");
            tcp.set_read_timeout(Some(Duration::from_secs(1))).expect("timeout");
            // An error is a client that went away.
            let _ = serve(Counted(tcp, &shared), encrypted, &shared);
        });
    }
}

/// Counts the bytes that arrive.
struct Counted<'a>(TcpStream, &'a Shared);

impl Read for Counted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.0.read(buf)?;
        self.1.received.fetch_add(count as u64, Ordering::SeqCst);
        Ok(count)
    }
}

impl Write for Counted<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Counts a connection as long as it lives, also if its thread panics.
struct Open<'a>(&'a Shared);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve(mut tcp: Counted<'_>, encrypted: bool, shared: &Shared) -> io::Result<()> {
    if !encrypted {
        return answer(&mut tcp, "http", shared);
    }
    let mut tls = ServerConnection::new(Arc::clone(&shared.tls)).map_err(io::Error::other)?;
    while tls.is_handshaking() {
        if let Err(e) = tls.complete_io(&mut tcp) {
            let name = tls.server_name().unwrap_or("no name").to_owned();
            let mut seen = shared.seen();
            seen.requests.push(format!("{name} no handshake: {e}"));
            return Err(e);
        }
    }
    let name = tls.server_name().unwrap_or("no name").to_owned();
    answer(&mut StreamOwned::new(tls, tcp), &name, shared)
}

/// Writes down every request on a connection and answers it with 200. Nothing that arrives is left out, however the
/// connection ends.
fn answer(stream: &mut (impl Read + Write), name: &str, shared: &Shared) -> io::Result<()> {
    let mut bytes = Vec::new();
    let mut buf = [0; 16 << 10];
    let end = loop {
        while let Some(length) = request_length(&bytes) {
            let request = String::from_utf8_lossy(&bytes[..length]).into_owned();
            bytes.drain(..length);
            let endless = request.split(' ').nth(1) == Some(ENDLESS);
            let mut seen = shared.seen();
            seen.requests.push(format!("{name} {request}"));
            drop(seen);
            if endless {
                stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000000000000\r\n\r\n")?;
                while !shared.stop.load(Ordering::Relaxed) {
                    stream.write_all(&buf)?;
                }
                return Ok(());
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nok\n")?;
            stream.flush()?;
        }
        match stream.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => bytes.extend_from_slice(&buf[..n]),
            Err(e) if is_pause(&e) && !shared.stop.load(Ordering::Relaxed) => {}
            Err(e) => break Err(e),
        }
    };
    if !bytes.is_empty() {
        let rest = String::from_utf8_lossy(&bytes).into_owned();
        let mut seen = shared.seen();
        seen.requests.push(format!("{name} incomplete: {rest}"));
    }
    end
}

/// The length of the first request in `bytes`, if all of it is there.
fn request_length(bytes: &[u8]) -> Option<usize> {
    let find = |what: &[u8], from: usize| {
        let at = bytes[from..].windows(what.len()).position(|part| part == what)?;
        Some(from + at + what.len())
    };
    let head = find(b"\r\n\r\n", 0)?;
    let text = String::from_utf8_lossy(&bytes[..head]).to_ascii_lowercase();
    let header = |name: &str| text.lines().find_map(|line| line.strip_prefix(name)).map(str::trim);
    if header("transfer-encoding:").is_some() {
        return find(b"0\r\n\r\n", head);
    }
    // If the length makes no sense, the request ends here, and what follows is written down as the next one.
    let body = header("content-length:").map_or(0, |length| length.parse().unwrap_or(0));
    let end = head.saturating_add(body);
    (bytes.len() >= end).then_some(end)
}
