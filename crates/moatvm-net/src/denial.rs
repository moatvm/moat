//! What the network of a VM has stopped, for the session log.

use std::net::Ipv4Addr;

use moatvm_log::{Event, PacketReason as Reason};

/// One packet of the guest that was stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Denial {
    /// Why it was stopped.
    pub reason: Reason,
    /// The IP protocol number: 1 is ICMP, 6 TCP, 17 UDP.
    pub protocol: u8,
    /// The address the packet claims to come from.
    pub source: Ipv4Addr,
    /// Where the guest wanted to go.
    pub destination: Ipv4Addr,
    /// The destination port, for TCP and UDP.
    pub port: Option<u16>,
}

impl Denial {
    /// Reads the start of an IPv4 packet, which may be cut off. `None` if it is not one.
    pub fn of_packet(reason: Reason, packet: &[u8]) -> Option<Self> {
        let header: &[u8; 20] = packet.first_chunk()?;
        if header[0] >> 4 != 4 {
            return None;
        }
        let address = |at: usize| Ipv4Addr::new(header[at], header[at + 1], header[at + 2], header[at + 3]);
        let protocol = header[9];
        let first_fragment = u16::from_be_bytes([header[6], header[7]]) & 0x1fff == 0;
        let transport = packet.get(usize::from(header[0] & 0xf) * 4..);
        let port = match transport {
            Some([_, _, high, low, ..]) if first_fragment && matches!(protocol, 6 | 17) => {
                Some(u16::from_be_bytes([*high, *low]))
            }
            _ => None,
        };
        Some(Self {
            reason,
            protocol,
            source: address(12),
            destination: address(16),
            port,
        })
    }

    /// What the session log says about it.
    pub fn event(&self) -> Event<'static> {
        Event::Packet {
            reason: self.reason,
            protocol: self.protocol,
            destination: self.destination,
            port: self.port,
        }
    }
}

/// How many packets of the guest were stopped so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Packets to somewhere the guest may not go, or more connections than it may have.
    pub denied: u64,
    /// Packets with a source address that is not the guest's.
    pub spoofed: u64,
}

impl Counters {
    /// What the session log says about them.
    pub fn event(&self) -> Event<'static> {
        Event::Firewall {
            denied: self.denied,
            spoofed: self.spoofed,
        }
    }
}
