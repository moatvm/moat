//! The network of a VM on macOS, which has no network namespaces and no nftables.
//!
//! The Ethernet frames of the VM arrive on a socket. A filter drops what is not allowed, and a TCP/IP stack ends the
//! guest's connections and passes them on to the proxy and the resolver. All of that parses what an attacker has
//! written, so it runs in a process of its own ([`run`]), away from the credentials. The session process has the other
//! end of the [`channel`] and believes nothing that comes from there. See `docs/stack.md`.

mod channel;
mod filter;
mod limit;
mod link;
mod process;
#[cfg(target_os = "macos")]
mod sandbox;
mod stack;
#[cfg(test)]
mod tests;

use std::io;
use std::net::Ipv4Addr;

pub use channel::{Connections, Denials, Inside, Outside, Queries, channel, frame_sockets};
pub use process::{NetworkProcess, network_process};
#[cfg(target_os = "macos")]
pub use sandbox::lock;

/// The addresses in the network of a VM, and its limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// The address of the services, and the gateway and name server of the guest.
    pub host: Ipv4Addr,
    pub host_mac: [u8; 6],
    pub guest: Ipv4Addr,
    pub guest_mac: [u8; 6],
    pub prefix_length: u8,
    /// How many TCP connections the guest can have at a time. Each takes 128 KiB.
    pub connections: usize,
}

/// Runs the network of a VM, until the VM or the session process is gone. Returns how that showed.
pub fn run(inside: Inside, config: Config) -> io::Error {
    stack::Stack::new(inside, config).run()
}
