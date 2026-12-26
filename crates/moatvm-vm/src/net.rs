//! A VM's network namespace: its tap device, its firewall and the sockets in it.

use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{TcpListener, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use moatvm_net::{Counters, Denial};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, netlink};
use rustix::thread::LinkNameSpaceType;

use crate::config::{GUEST_MAC, TAP};
use crate::denial;
use crate::firewall;
use crate::{GUEST_ADDRESS, HOST_ADDRESS, PREFIX_LENGTH, Sockets};

/// A network namespace with a name, which `ip netns` and the jailer know it by.
#[derive(Debug)]
pub struct Namespace {
    name: String,
}

impl Namespace {
    pub fn new(name: String) -> Self {
        Self { name }
    }

    pub fn path(&self) -> PathBuf {
        Path::new("/run/netns").join(&self.name)
    }

    /// Makes the namespace with the tap device for a VM that runs as `uid`.
    pub fn create(&self, uid: u32) -> io::Result<()> {
        ip(&["netns", "add", &self.name])?;
        self.enter(|| {
            // Before there is an interface: some settings are copied from the host, some only count for new interfaces.
            sysctls()?;
            let uid = uid.to_string();
            ip(&["tuntap", "add", "dev", TAP, "mode", "tap", "user", &uid, "group", &uid])?;
            configure()
        })
    }

    /// Removes the namespace, if there is one. Sockets in it keep it alive, but without an interface.
    pub fn delete(&self) -> io::Result<()> {
        if !self.path().exists() {
            return Ok(());
        }
        // Whoever still holds a socket must not keep the tap device alive with it.
        let _ = self.enter(|| ip(&["link", "del", TAP]));
        ip(&["netns", "del", &self.name])
    }

    /// Runs `f` on a thread of its own in the namespace. Sockets and processes it makes belong there and stay there.
    pub fn enter<T: Send>(&self, f: impl FnOnce() -> io::Result<T> + Send) -> io::Result<T> {
        let namespace = File::open(self.path())?;
        std::thread::scope(|scope| {
            let thread = scope.spawn(move || {
                rustix::thread::move_into_link_name_space(namespace.as_fd(), Some(LinkNameSpaceType::Network))?;
                f()
            });
            thread
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("the thread in the network namespace panicked")))
        })
    }

    /// Opens what the guest will be able to reach.
    pub fn sockets(&self) -> io::Result<Sockets> {
        self.enter(|| {
            let listen = |port| {
                let listener = TcpListener::bind((HOST_ADDRESS, port))?;
                listener.set_nonblocking(true)?;
                // The standard library lets 128 connections wait, which a package manager can exceed in one go.
                rustix::net::listen(&listener, 4096)?;
                Ok::<_, io::Error>(listener)
            };
            let dns_udp = UdpSocket::bind((HOST_ADDRESS, 53))?;
            dns_udp.set_nonblocking(true)?;
            Ok(Sockets {
                http: listen(80)?,
                https: listen(443)?,
                proxy: listen(3128)?,
                dns_udp,
                dns_tcp: listen(53)?,
            })
        })
    }

    pub fn denials(&self) -> io::Result<Denials> {
        self.enter(Denials::open)
    }

    pub fn counters(&self) -> io::Result<Counters> {
        let output = self.enter(|| run(tool("nft").args(["-j", "list", "counters", "table", "inet", "moat"])))?;
        Ok(firewall::parse_counters(&output)?)
    }
}

/// Sets what a new namespace does not get right by itself: IPv4 settings start with the host's values, and a host
/// that runs containers forwards packets.
fn sysctls() -> io::Result<()> {
    for (key, value) in [
        ("ipv4/ip_forward", "0"),
        ("ipv4/conf/all/route_localnet", "0"),
        ("ipv4/conf/default/route_localnet", "0"),
        ("ipv4/conf/all/proxy_arp", "0"),
        ("ipv4/conf/default/proxy_arp", "0"),
        ("ipv4/conf/default/rp_filter", "1"),
        ("ipv6/conf/all/disable_ipv6", "1"),
        ("ipv6/conf/default/disable_ipv6", "1"),
    ] {
        match fs::write(Path::new("/proc/sys/net").join(key), value) {
            // A host without IPv6 has nothing to turn off.
            Err(e) if e.kind() == io::ErrorKind::NotFound && key.starts_with("ipv6") => {}
            other => other.map_err(|e| io::Error::new(e.kind(), format!("sysctl net/{key}: {e}")))?,
        }
    }
    Ok(())
}

/// Sets up the interface [`TAP`] and the firewall in the namespace this thread is in. The rules come first: the
/// interface never carries a packet without them.
fn configure() -> io::Result<()> {
    let mut nft = tool("nft");
    nft.args(["-f", "-"]);
    run_with_input(&mut nft, firewall::rules().as_bytes())?;
    // Connections that are over leave the tables soon, so that the limits count only what is open.
    for (key, seconds) in [
        ("tcp_timeout_time_wait", "10"),
        ("udp_timeout", "5"),
        ("udp_timeout_stream", "10"),
    ] {
        fs::write(format!("/proc/sys/net/netfilter/nf_conntrack_{key}"), seconds)?;
    }
    ip(&["addr", "add", &format!("{HOST_ADDRESS}/{PREFIX_LENGTH}"), "dev", TAP])?;
    ip(&["link", "set", TAP, "up"])?;
    // The guest need not be asked for its address, and cannot give another one.
    let guest = GUEST_ADDRESS.to_string();
    ip(&[
        "neigh",
        "replace",
        &guest,
        "lladdr",
        GUEST_MAC,
        "nud",
        "permanent",
        "dev",
        TAP,
    ])
}

fn ip(args: &[&str]) -> io::Result<()> {
    run(tool("ip").args(args)).map(drop)
}

/// A command of the system. Debian leaves the directories of the administrator's commands out of a normal user's PATH.
pub fn tool(name: &str) -> Command {
    // Never an empty first entry: that would mean the current directory.
    let path = std::env::var_os("PATH").filter(|p| !p.is_empty());
    let mut path = path.unwrap_or_else(|| "/usr/bin:/bin".into());
    path.push(":/usr/sbin:/sbin");
    let mut command = Command::new(name);
    command.env("PATH", path);
    command
}

/// Runs a command and returns its output. If it fails, the error has what it wrote to stderr.
pub fn run(command: &mut Command) -> io::Result<Vec<u8>> {
    run_with_input(command, b"")
}

fn run_with_input(command: &mut Command, input: &[u8]) -> io::Result<Vec<u8>> {
    let name = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("{name}: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A command that ends early says why on stderr.
        let _ = stdin.write_all(input);
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let message: String = String::from_utf8_lossy(&output.stderr)
            .trim()
            .chars()
            .take(500)
            .collect();
        return Err(io::Error::other(format!("{name}: {}: {message}", output.status)));
    }
    Ok(output.stdout)
}

/// The packets the firewall stops, while they come in. At most 20 per second; the counters
/// ([`crate::Vm::counters`]) have all of them.
#[derive(Debug)]
pub struct Denials {
    socket: OwnedFd,
}

/// For a subscription that another process has made. Reading it needs no rights.
impl From<OwnedFd> for Denials {
    fn from(socket: OwnedFd) -> Self {
        Self { socket }
    }
}

impl AsFd for Denials {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl Denials {
    /// Subscribes to the packet log of the namespace this thread is in.
    fn open() -> io::Result<Self> {
        let socket = rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            Some(netlink::NETFILTER),
        )?;
        rustix::net::bind(&socket, &netlink::SocketAddrNetlink::new(0, 0))?;
        rustix::net::send(&socket, &denial::subscribe(firewall::LOG_GROUP), SendFlags::empty())?;
        let denials = Self { socket };
        // The kernel handles the request within send, so the answer is there.
        let mut buf = [0; 1024];
        let (length, _) = rustix::net::recv(&denials.socket, &mut buf, RecvFlags::empty())?;
        match denial::answer(&buf[..length]) {
            Some(0) => Ok(denials),
            Some(error) => Err(io::Error::from_raw_os_error(error)),
            None => Err(io::Error::other("no answer from the kernel's packet log")),
        }
    }

    /// Waits up to `timeout` for packets and returns them; none if the time is over.
    pub fn next(&mut self, timeout: Duration) -> io::Result<Vec<Denial>> {
        let timeout = Timespec::try_from(timeout).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut buf = vec![0; 64 << 10];
        let mut fds = [PollFd::new(&self.socket, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => return Ok(Vec::new()),
            other => other?,
        };
        match rustix::net::recv(&self.socket, &mut buf, RecvFlags::empty()) {
            Ok((length, _)) => Ok(denial::parse(&buf[..length])),
            // More came than fits; the counters still have them.
            Err(rustix::io::Errno::NOBUFS | rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;
