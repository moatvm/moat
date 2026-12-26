//! What may come out of the VM: the rules of `firewall.rs` in `moatvm-vm`, as a function.

use std::net::Ipv4Addr;

use moatvm_log::PacketReason as Reason;
use moatvm_net::Denial;

use crate::Config;

/// Which service of the session a connection is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// The proxy, which finds out by itself what is spoken.
    Web,
    /// The resolver.
    Dns,
}

/// A TCP connection of the guest. The guest has one address, so its port is enough.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Flow {
    pub guest_port: u16,
    pub address: Ipv4Addr,
    pub port: u16,
}

/// What happens to a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// ARP, and DNS over UDP: for the stack.
    Pass,
    /// TCP to a service: for the stack. With `opens`, it is the first packet of a connection.
    Connection { service: Service, flow: Flow, opens: bool },
    /// Not allowed. The stack gets it all the same, because nobody listens there: it answers with a reset or an ICMP
    /// error, so that a tool fails at once and not after a timeout.
    Refuse(Denial),
    /// Not allowed, or broken, and not answered. What can be said about it goes into the log.
    Drop(Reason, Option<Denial>),
    /// IPv6. Every guest sends some by itself, so it is neither counted nor logged.
    Ignore,
}

const ETHERNET: usize = 14;
const ARP: [u8; 2] = [0x08, 0x06];
const IPV4: [u8; 2] = [0x08, 0x00];
const IPV6: [u8; 2] = [0x86, 0xdd];
/// ARP for Ethernet and IPv4: the types, and the lengths of both addresses.
const ARP_IPV4: [u8; 6] = [0, 1, 0x08, 0, 6, 4];
const TCP: u8 = 6;
const UDP: u8 = 17;

/// Decides about a frame. Whatever is in it, this does not fail.
pub fn judge(frame: &[u8], config: &Config) -> Verdict {
    let broken = Verdict::Drop(Reason::Denied, None);
    let Some((header, packet)) = frame.split_first_chunk::<ETHERNET>() else {
        return broken;
    };
    let kind = [header[12], header[13]];
    if kind == IPV6 {
        return Verdict::Ignore;
    }
    let from_guest = header[6..12] == config.guest_mac;
    match kind {
        ARP => match packet.first_chunk::<28>() {
            None => broken,
            Some(arp)
                if from_guest
                    && arp[..6] == ARP_IPV4
                    && arp[8..14] == config.guest_mac
                    && arp[14..18] == config.guest.octets() =>
            {
                Verdict::Pass
            }
            Some(_) => Verdict::Drop(Reason::Spoofed, None),
        },
        IPV4 => judge_ipv4(packet, from_guest, config),
        _ if from_guest => broken,
        _ => Verdict::Drop(Reason::Spoofed, None),
    }
}

fn judge_ipv4(packet: &[u8], from_guest: bool, config: &Config) -> Verdict {
    let Some(denial) = Denial::of_packet(Reason::Denied, packet) else {
        return Verdict::Drop(Reason::Denied, None);
    };
    if !from_guest || denial.source != config.guest {
        let reason = Reason::Spoofed;
        return Verdict::Drop(reason, Some(Denial { reason, ..denial }));
    }
    let drop = Verdict::Drop(Reason::Denied, Some(denial));
    // `of_packet` has seen the 20 bytes. No options: nobody needs them, and some of them choose a route.
    let length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
    let Some(transport) = packet.get(20..length).filter(|_| packet[0] == 0x45 && !fragment) else {
        return drop;
    };
    match (denial.protocol, transport) {
        (TCP, tcp) if tcp.len() >= 20 => {
            let [guest_port, port] = [0, 2].map(|at| u16::from_be_bytes([tcp[at], tcp[at + 1]]));
            let service = match port {
                80 | 443 => Service::Web,
                3128 if denial.destination == config.host => Service::Web,
                53 => Service::Dns,
                _ => return Verdict::Refuse(denial),
            };
            let flow = Flow {
                guest_port,
                address: denial.destination,
                port,
            };
            // SYN, without ACK, RST and FIN.
            let opens = tcp[13] & 0b1_0111 == 0b10;
            Verdict::Connection { service, flow, opens }
        }
        (UDP, udp) if udp.len() >= 8 => match denial.port {
            Some(53) => Verdict::Pass,
            _ => Verdict::Refuse(denial),
        },
        _ => drop,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tests::{CONFIG, Random};

    const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
    const SYN: u8 = 0b10;

    /// A frame of the guest with an IPv4 packet, as it should be apart from checksums.
    pub fn ipv4(protocol: u8, to: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let mut frame = [&CONFIG.host_mac[..], &CONFIG.guest_mac, &IPV4].concat();
        frame.extend([0x45, 0]);
        frame.extend((20 + payload.len() as u16).to_be_bytes());
        frame.extend([0, 0, 0x40, 0, 64, protocol, 0, 0]); // must not be fragmented
        frame.extend(CONFIG.guest.octets());
        frame.extend(to.octets());
        frame.extend(payload);
        frame
    }

    pub fn tcp(to: Ipv4Addr, port: u16, flags: u8) -> Vec<u8> {
        let mut segment = vec![0; 20];
        segment[..2].copy_from_slice(&40_000_u16.to_be_bytes());
        segment[2..4].copy_from_slice(&port.to_be_bytes());
        segment[12] = 5 << 4;
        segment[13] = flags;
        ipv4(TCP, to, &segment)
    }

    pub fn udp(to: Ipv4Addr, port: u16) -> Vec<u8> {
        ipv4(
            UDP,
            to,
            &[&[0x9c, 0x40][..], &port.to_be_bytes(), &[0, 8, 0, 0]].concat(),
        )
    }

    pub fn arp() -> Vec<u8> {
        let mut frame = [&[0xff; 6][..], &CONFIG.guest_mac, &ARP, &ARP_IPV4, &[0, 1]].concat();
        frame.extend(CONFIG.guest_mac);
        frame.extend(CONFIG.guest.octets());
        frame.extend([0; 6]);
        frame.extend(CONFIG.host.octets());
        frame
    }

    fn with(mut frame: Vec<u8>, at: usize, value: u8) -> Vec<u8> {
        frame[at] = value;
        frame
    }

    #[test]
    fn what_goes_where() {
        let connection = |service, address, port, opens| Verdict::Connection {
            service,
            flow: Flow {
                guest_port: 40_000,
                address,
                port,
            },
            opens,
        };
        for (name, frame, want) in [
            ("ARP", arp(), Verdict::Pass),
            ("DNS", udp(CONFIG.host, 53), Verdict::Pass),
            ("DNS to another server", udp(ELSEWHERE, 53), Verdict::Pass),
            (
                "HTTPS",
                tcp(ELSEWHERE, 443, SYN),
                connection(Service::Web, ELSEWHERE, 443, true),
            ),
            (
                "HTTP",
                tcp(ELSEWHERE, 80, SYN),
                connection(Service::Web, ELSEWHERE, 80, true),
            ),
            (
                "the proxy",
                tcp(CONFIG.host, 3128, SYN),
                connection(Service::Web, CONFIG.host, 3128, true),
            ),
            (
                "DNS over TCP",
                tcp(ELSEWHERE, 53, SYN),
                connection(Service::Dns, ELSEWHERE, 53, true),
            ),
            (
                "an answer",
                tcp(ELSEWHERE, 443, SYN | 0x10),
                connection(Service::Web, ELSEWHERE, 443, false),
            ),
            (
                "a reset",
                tcp(ELSEWHERE, 443, SYN | 0x04),
                connection(Service::Web, ELSEWHERE, 443, false),
            ),
            (
                "IPv6",
                with(arp(), 12, 0x86)
                    .into_iter()
                    .enumerate()
                    .map(|(i, b)| if i == 13 { 0xdd } else { b })
                    .collect(),
                Verdict::Ignore,
            ),
        ] {
            assert_eq!(judge(&frame, &CONFIG), want, "{name}");
        }
    }

    #[test]
    fn what_is_refused() {
        let denial = |protocol, destination, port| Denial {
            reason: Reason::Denied,
            protocol,
            source: CONFIG.guest,
            destination,
            port,
        };
        for (frame, want) in [
            (tcp(ELSEWHERE, 22, SYN), denial(TCP, ELSEWHERE, Some(22))),
            (tcp(ELSEWHERE, 3128, SYN), denial(TCP, ELSEWHERE, Some(3128))),
            (tcp(CONFIG.host, 22, SYN), denial(TCP, CONFIG.host, Some(22))),
            (udp(ELSEWHERE, 443), denial(UDP, ELSEWHERE, Some(443))),
            (udp(CONFIG.host, 80), denial(UDP, CONFIG.host, Some(80))),
        ] {
            assert_eq!(judge(&frame, &CONFIG), Verdict::Refuse(want));
        }
    }

    #[test]
    fn what_is_dropped() {
        let good = || tcp(ELSEWHERE, 443, SYN);
        for (name, frame, reason) in [
            ("nothing", vec![], Reason::Denied),
            ("half a header", arp()[..13].to_vec(), Reason::Denied),
            ("half an ARP", arp()[..41].to_vec(), Reason::Denied),
            ("another protocol", with(arp(), 13, 0x99), Reason::Denied),
            ("ICMP", ipv4(1, ELSEWHERE, &[8, 0, 0, 0, 0, 0, 0, 0]), Reason::Denied),
            ("options", with(good(), 14, 0x46), Reason::Denied),
            ("a short header", with(good(), 14, 0x44), Reason::Denied),
            ("version 6", with(good(), 14, 0x65), Reason::Denied),
            ("a first fragment", with(good(), 20, 0x20), Reason::Denied),
            ("a later fragment", with(good(), 21, 1), Reason::Denied),
            ("longer than the frame", with(good(), 17, 41), Reason::Denied),
            ("shorter than a header", with(good(), 17, 19), Reason::Denied),
            ("half a TCP header", with(good(), 17, 39), Reason::Denied),
            ("another MAC", with(good(), 11, 3), Reason::Spoofed),
            ("another address", with(good(), 29, 1), Reason::Spoofed),
            ("ARP from another MAC", with(arp(), 11, 3), Reason::Spoofed),
            ("ARP about another MAC", with(arp(), 27, 3), Reason::Spoofed),
            ("ARP about another address", with(arp(), 31, 1), Reason::Spoofed),
        ] {
            let got = judge(&frame, &CONFIG);
            assert!(matches!(got, Verdict::Drop(r, _) if r == reason), "{name}: {got:?}");
        }
    }

    /// Whatever the guest sends: what passes is from the guest and for a service.
    #[test]
    fn nothing_else_passes() {
        let mut random = Random::new(1);
        let good = [
            arp(),
            udp(ELSEWHERE, 53),
            tcp(ELSEWHERE, 443, SYN),
            tcp(CONFIG.host, 3128, SYN),
        ];
        let mut passed = 0;
        for _ in 0..500_000 {
            let mut frame = good[random.below(good.len())].clone();
            for _ in 0..=random.below(3) {
                let at = random.below(frame.len());
                frame[at] = random.byte();
            }
            frame.truncate(frame.len() - random.below(3) * random.below(frame.len()) / 2);
            let verdict = judge(&frame, &CONFIG);
            if !matches!(verdict, Verdict::Pass | Verdict::Connection { .. }) {
                continue;
            }
            passed += 1;
            assert_eq!(frame[6..12], CONFIG.guest_mac);
            if frame[12..14] == ARP {
                assert_eq!(frame[28..32], CONFIG.guest.octets());
                continue;
            }
            assert_eq!(
                (&frame[12..15], &frame[26..30]),
                (&[8, 0, 0x45][..], &CONFIG.guest.octets()[..])
            );
            let port = u16::from_be_bytes([frame[36], frame[37]]);
            let to_host = frame[30..34] == CONFIG.host.octets();
            assert!(
                matches!((frame[23], port), (TCP, 53 | 80 | 443) | (UDP, 53))
                    || (frame[23], port, to_host) == (TCP, 3128, true),
                "{verdict:?}"
            );
        }
        assert!(
            passed > 10_000,
            "only {passed} frames passed, so this has tested nothing"
        );
    }
}
