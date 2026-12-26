//! Packets the firewall stopped, as the kernel's packet log (NFLOG, over netlink) reports them.
//!
//! The messages come from the kernel, but the packets in them are the guest's: every length is checked.

#![cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the Linux backend has NFLOG")
)]

use std::net::Ipv4Addr;

use moatvm_log::{Event, PacketReason as Reason};

use crate::firewall::{PREFIX_DENIED, PREFIX_SPOOFED};

/// One packet the firewall stopped.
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

const NLMSG_HEADER: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NFGEN_HEADER: usize = 4;
/// `NFNL_SUBSYS_ULOG << 8`, with the message types `NFULNL_MSG_PACKET` and `NFULNL_MSG_CONFIG`.
const MSG_PACKET: u16 = 4 << 8;
const MSG_CONFIG: u16 = 4 << 8 | 1;
const ATTR_PAYLOAD: u16 = 9;
const ATTR_PREFIX: u16 = 10;

/// The message that subscribes a netlink socket to a log group.
pub fn subscribe(group: u16) -> Vec<u8> {
    let mut attributes = Vec::new();
    let mut attribute = |kind: u16, value: &[u8]| {
        attributes.extend_from_slice(&(4 + value.len() as u16).to_ne_bytes());
        attributes.extend_from_slice(&kind.to_ne_bytes());
        attributes.extend_from_slice(value);
        attributes.resize(attributes.len().next_multiple_of(4), 0);
    };
    attribute(1, &[1]); // NFULA_CFG_CMD: NFULNL_CFG_CMD_BIND
    attribute(2, &[0, 0, 0, 128, 2, 0]); // NFULA_CFG_MODE: 128 bytes of each packet, NFULNL_COPY_PACKET
    attribute(4, &10_u32.to_be_bytes()); // NFULA_CFG_TIMEOUT: deliver after 0.1 seconds at the latest

    let length = (NLMSG_HEADER + NFGEN_HEADER + attributes.len()) as u32;
    let mut message = Vec::new();
    message.extend_from_slice(&length.to_ne_bytes());
    message.extend_from_slice(&MSG_CONFIG.to_ne_bytes());
    message.extend_from_slice(&5_u16.to_ne_bytes()); // NLM_F_REQUEST | NLM_F_ACK
    message.extend_from_slice(&[0; 8]); // sequence number and port
    message.extend_from_slice(&[0, 0]); // any address family, version 0
    message.extend_from_slice(&group.to_be_bytes());
    message.extend_from_slice(&attributes);
    message
}

/// The error number in the kernel's answer to [`subscribe`]; 0 means it worked.
pub fn answer(datagram: &[u8]) -> Option<i32> {
    messages(datagram)
        .find(|(kind, _)| *kind == NLMSG_ERROR)
        .and_then(|(_, body)| Some(-i32::from_ne_bytes(body.get(..4)?.try_into().ok()?)))
}

/// The packets in one datagram from the kernel.
pub fn parse(datagram: &[u8]) -> Vec<Denial> {
    messages(datagram)
        .filter(|(kind, _)| *kind == MSG_PACKET)
        .filter_map(|(_, body)| {
            let (mut reason, mut packet) = (None, None);
            for (kind, value) in Attributes(body.get(NFGEN_HEADER..)?) {
                match kind {
                    ATTR_PREFIX => {
                        reason = match value.strip_suffix(b"\0").unwrap_or(value) {
                            p if p == PREFIX_DENIED.as_bytes() => Some(Reason::Denied),
                            p if p == PREFIX_SPOOFED.as_bytes() => Some(Reason::Spoofed),
                            _ => None,
                        }
                    }
                    ATTR_PAYLOAD => packet = Some(value),
                    _ => {}
                }
            }
            read_packet(reason?, packet?)
        })
        .collect()
}

/// Reads the start of an IPv4 packet.
fn read_packet(reason: Reason, packet: &[u8]) -> Option<Denial> {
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
    Some(Denial {
        reason,
        protocol,
        source: address(12),
        destination: address(16),
        port,
    })
}

/// The netlink messages in a datagram: type and what follows the header.
fn messages(mut rest: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let header: &[u8; NLMSG_HEADER] = rest.first_chunk()?;
        let length = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let body = rest.get(NLMSG_HEADER..length)?;
        rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
        Some((u16::from_ne_bytes([header[4], header[5]]), body))
    })
}

struct Attributes<'a>(&'a [u8]);

impl<'a> Iterator for Attributes<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let header: &[u8; 4] = self.0.first_chunk()?;
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let value = self.0.get(4..length)?;
        self.0 = self.0.get(length.next_multiple_of(4)..).unwrap_or_default();
        // The two highest bits are flags.
        Some((u16::from_ne_bytes([header[2], header[3]]) & 0x3fff, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = [(4 + value.len() as u16).to_ne_bytes(), kind.to_ne_bytes()].concat();
        out.extend_from_slice(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = ((NLMSG_HEADER + body.len()) as u32).to_ne_bytes().to_vec();
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&[0; 10]);
        out.extend_from_slice(body);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn logged(prefix: &[u8], packet: &[u8]) -> Vec<u8> {
        let body = [
            vec![2, 0, 0, 1],
            attribute(ATTR_PREFIX, prefix),
            attribute(ATTR_PAYLOAD, packet),
        ]
        .concat();
        message(MSG_PACKET, &body)
    }

    /// An IPv4 packet from the guest to 10.0.0.5, port 22 or what the bytes there mean in another protocol.
    fn packet(protocol: u8, fragment: u8) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 24, 0, 0, 0, fragment, 64, protocol, 0, 0];
        p.extend_from_slice(&[198, 18, 0, 2, 10, 0, 0, 5]);
        p.extend_from_slice(&[0x80, 0, 0, 22]);
        p
    }

    #[test]
    fn packets() {
        let tcp = Denial {
            reason: Reason::Denied,
            protocol: 6,
            source: GUEST,
            destination: Ipv4Addr::new(10, 0, 0, 5),
            port: Some(22),
        };
        const GUEST: Ipv4Addr = crate::GUEST_ADDRESS;
        let icmp = Denial {
            protocol: 1,
            port: None,
            reason: Reason::Spoofed,
            ..tcp
        };
        let datagram = [logged(b"denied\0", &packet(6, 0)), logged(b"spoofed\0", &packet(1, 0))].concat();
        assert_eq!(parse(&datagram), [tcp, icmp]);
        assert_eq!(
            parse(&logged(b"denied\0", &packet(6, 9))),
            [Denial { port: None, ..tcp }],
            "later fragment"
        );
        assert_eq!(
            parse(&logged(b"denied\0", &packet(6, 0)[..20])),
            [Denial { port: None, ..tcp }],
            "cut off"
        );
    }

    #[test]
    fn nonsense() {
        let good = logged(b"denied\0", &packet(6, 0));
        for end in 0..good.len() {
            parse(&good[..end]); // must not panic
        }
        for at in 0..good.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut bad = good.clone();
                bad[at] = value;
                parse(&bad);
            }
        }
        for (name, datagram) in [
            ("another prefix", logged(b"other\0", &packet(6, 0))),
            ("IPv6", logged(b"denied\0", &[0x60; 40])),
            ("a short packet", logged(b"denied\0", &[0x45; 19])),
            ("another message", message(NLMSG_ERROR, &[0; 20])),
        ] {
            assert_eq!(parse(&datagram), [], "{name}");
        }
    }

    #[test]
    fn answers() {
        assert_eq!(answer(&message(NLMSG_ERROR, &0_i32.to_ne_bytes())), Some(0));
        assert_eq!(answer(&message(NLMSG_ERROR, &(-1_i32).to_ne_bytes())), Some(1));
        assert_eq!(answer(b""), None);
    }
}
