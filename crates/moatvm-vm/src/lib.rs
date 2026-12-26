//! Runs a session's microVM in a network that ends at the policy proxy and the resolver.
//!
//! [`Host::base`] keeps the image that VMs start from, and [`Host::prepare`] makes the jail and the network of a VM and hands out the sockets the guest will reach. Once
//! something serves them, [`Prepared::boot`] starts Firecracker. Dropping the [`Vm`] kills it and removes everything.
//! See `docs/vm.md`.
//!
//! What comes out of the VM, and out of Firecracker's own directory, counts as written by an attacker.

mod config;
mod denial;
mod error;
mod firewall;
mod vsock;

#[cfg(target_os = "linux")]
mod base;
#[cfg(target_os = "linux")]
mod cgroup;
#[cfg(target_os = "linux")]
#[path = "host_linux.rs"]
mod host;
#[cfg(not(target_os = "linux"))]
#[path = "host_other.rs"]
mod host;
#[cfg(target_os = "linux")]
mod net;
#[cfg(target_os = "linux")]
mod slot;

use std::net::{Ipv4Addr, TcpListener, UdpSocket};

pub use config::{Disk, HostConfig, MAX_DISKS, VmSpec};
pub use denial::Denial;
pub use error::Error;
pub use firewall::Counters;
pub use host::{Base, Denials, Host, Prepared, Vm};
pub use moatvm_log::PacketReason as Reason;
pub use vsock::connect as connect_port;

/// The result of everything in this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// The host's address in every VM's network: gateway, name server and proxy. The resolver answers allowed names with it.
pub const HOST_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// The guest's address in its network, with a prefix length of [`PREFIX_LENGTH`].
pub const GUEST_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
/// The prefix length of the network of a VM.
pub const PREFIX_LENGTH: u8 = 30;

/// The sockets that a guest can reach, and the only ones. They are bound to [`HOST_ADDRESS`] in the VM's network
/// namespace and non-blocking; whoever serves them stays in the namespace it is in.
#[derive(Debug)]
pub struct Sockets {
    /// Port 80. Every connection of the guest to any address on port 80 ends here.
    pub http: TcpListener,
    /// Port 443. Every connection of the guest to any address on port 443 ends here.
    pub https: TcpListener,
    /// Port 3128, for programs that are told to use a proxy.
    pub proxy: TcpListener,
    /// Port 53. Every DNS query of the guest over UDP ends here.
    pub dns_udp: UdpSocket,
    /// Port 53. Every DNS connection of the guest over TCP ends here.
    pub dns_tcp: TcpListener,
}

/// What [`Host::prepare`] makes.
#[derive(Debug)]
pub struct NewVm {
    /// The VM, not started yet.
    pub vm: Prepared,
    /// What the guest can connect to.
    pub sockets: Sockets,
    /// What the firewall stops.
    pub denials: Denials,
}
