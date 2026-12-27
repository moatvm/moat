//! Runs a session's microVM in a network that ends at the policy proxy and the resolver.
//!
//! [`Host::prepare`] makes everything a VM needs and hands out the sockets the guest will reach. Once something serves
//! them, [`Prepared::boot`] starts the VM. Dropping the [`Vm`] kills it and removes everything. On Linux that is a jail
//! for Firecracker with a network of its own, and `Host::base` keeps the image that VMs start from (`docs/vm.md`). On
//! macOS it is Virtualization.framework and a process for the network (`docs/vm-macos.md`).
//!
//! What comes out of the VM, and out of Firecracker's own directory, counts as written by an attacker.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod command;
mod config;
mod denial;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod disk;
mod error;
mod firewall;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod kept;
mod usage;
mod vsock;

#[cfg(target_os = "linux")]
mod base;
#[cfg(target_os = "linux")]
mod cgroup;
#[cfg(target_os = "linux")]
#[path = "host_linux.rs"]
mod host;
#[cfg(target_os = "macos")]
#[path = "host_macos.rs"]
mod host;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[path = "host_other.rs"]
mod host;
#[cfg(target_os = "linux")]
mod net;
#[cfg(target_os = "linux")]
mod slot;
#[cfg(target_os = "macos")]
mod vz;

use std::net::Ipv4Addr;

pub use config::{Disk, HostConfig, MAX_DISKS, VmSpec};
pub use error::Error;
#[cfg(not(target_os = "macos"))]
pub use host::Base;
#[cfg(target_os = "macos")]
pub use host::Sockets;
pub use host::{Denials, Host, Prepared, Vm};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use kept::Kept;
pub use moatvm_log::PacketReason as Reason;
pub use moatvm_net::{Counters, Denial};
pub use usage::{Reading, Usage};
pub use vsock::connect as connect_port;

/// The result of everything in this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// The host's address in every VM's network: gateway, name server and proxy. The resolver answers allowed names with it.
pub const HOST_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// The guest's address in its network, with a prefix length of [`PREFIX_LENGTH`].
pub const GUEST_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
/// The prefix length of the network of a VM.
pub const PREFIX_LENGTH: u8 = 30;

/// The argument with which `HostConfig::network_process` is started on macOS. It then has to call [`network_process`].
pub const NETWORK_PROCESS: &str = "network-process";

/// What the process for the network of a VM does, on macOS. Elsewhere there is none. An error means that it could not
/// start, and whoever has started it knows about it already.
pub fn network_process() -> std::result::Result<(), String> {
    #[cfg(target_os = "macos")]
    return moatvm_stack::network_process();
    #[cfg(not(target_os = "macos"))]
    return Err("only VMs on macOS have a network process".to_owned());
}

/// The sockets that a guest can reach, and the only ones. They are bound to [`HOST_ADDRESS`] in the VM's network
/// namespace and non-blocking; whoever serves them stays in the namespace it is in.
#[cfg(not(target_os = "macos"))]
#[derive(Debug)]
pub struct Sockets {
    /// Port 80. Every connection of the guest to any address on port 80 ends here.
    pub http: std::net::TcpListener,
    /// Port 443. Every connection of the guest to any address on port 443 ends here.
    pub https: std::net::TcpListener,
    /// Port 3128, for programs that are told to use a proxy.
    pub proxy: std::net::TcpListener,
    /// Port 53. Every DNS query of the guest over UDP ends here.
    pub dns_udp: std::net::UdpSocket,
    /// Port 53. Every DNS connection of the guest over TCP ends here.
    pub dns_tcp: std::net::TcpListener,
}

#[cfg(not(target_os = "macos"))]
impl Sockets {
    /// For the proxy and the resolver. Has to be called in the context of a tokio runtime.
    pub fn into_services(
        self,
    ) -> std::io::Result<moatvm_net::Services<tokio::net::TcpListener, tokio::net::UdpSocket>> {
        use tokio::net::{TcpListener, UdpSocket};

        let web = [self.http, self.https, self.proxy]
            .into_iter()
            .map(TcpListener::from_std);
        Ok(moatvm_net::Services {
            web: web.collect::<std::io::Result<_>>()?,
            dns_tcp: TcpListener::from_std(self.dns_tcp)?,
            dns_udp: UdpSocket::from_std(self.dns_udp)?,
        })
    }
}

/// What [`Host::prepare`] makes.
#[derive(Debug)]
pub struct NewVm {
    /// The VM, not started yet.
    pub vm: Prepared,
    /// What the guest can connect to. On macOS the VM ends when nobody has them any more.
    pub sockets: Sockets,
    /// What the firewall stops.
    pub denials: Denials,
    /// What the VM takes from this machine. On macOS nobody has found out yet where to get that.
    #[cfg(not(target_os = "macos"))]
    pub usage: Usage,
}

/// What is gone after `Host::forget`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Forgotten {
    /// The number of copies.
    pub copies: u64,
    /// How many bytes that has freed so far. What VMs still read is free when they end.
    pub freed: u64,
}
