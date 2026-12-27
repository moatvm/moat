//! Which addresses the proxy may connect to.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nix::ifaddrs::getifaddrs;

/// A network this machine is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    addr: IpAddr,
    prefix: u32,
}

impl Network {
    /// The network of an interface with the address `addr` and a netmask of `prefix` bits.
    ///
    /// With IPv6, it is at least the /56 around the address. A provider gives a site a whole range of networks (/56 or
    /// /48), of which each interface shows only one, and the machine can reach the others through its router.
    pub fn around(addr: IpAddr, prefix: u32) -> Self {
        let prefix = match addr {
            // A shorter one is a mistake, and must not take half of the internet away.
            IpAddr::V4(_) => prefix.max(16),
            IpAddr::V6(_) => prefix.clamp(48, 56),
        };
        Self { addr, prefix }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, embedded(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => (net.to_bits() ^ ip.to_bits()).leading_zeros() >= self.prefix,
            (IpAddr::V6(net), IpAddr::V6(ip)) => (net.to_bits() ^ ip.to_bits()).leading_zeros() >= self.prefix,
            _ => false,
        }
    }
}

/// The networks of the interfaces of this machine, as they are now. The devices in them can have public addresses,
/// above all with IPv6, and still trust everything that comes from inside.
pub fn local_networks() -> io::Result<Vec<Network>> {
    let mut networks = Vec::new();
    for interface in getifaddrs()? {
        let (Some(addr), Some(mask)) = (interface.address, interface.netmask) else {
            continue;
        };
        if let (Some(addr), Some(mask)) = (addr.as_sockaddr_in(), mask.as_sockaddr_in()) {
            networks.push(Network::around(addr.ip().into(), mask.ip().to_bits().leading_ones()));
        } else if let (Some(addr), Some(mask)) = (addr.as_sockaddr_in6(), mask.as_sockaddr_in6()) {
            networks.push(Network::around(addr.ip().into(), mask.ip().to_bits().leading_ones()));
        }
    }
    Ok(networks)
}

/// The IPv4 address an IPv6 address stands for, if it does: mapped (::ffff:a.b.c.d) or NAT64, through which a host
/// without IPv4 reaches the IPv4 internet.
fn embedded(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else {
        return ip;
    };
    match v6.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] => Ipv4Addr::from_bits(v6.to_bits() as u32).into(),
        _ => ip.to_canonical(),
    }
}

/// Whether `ip` is an address on the public internet. Everything else is refused after resolving a name: private,
/// loopback, link-local and Azure's own (cloud metadata), ULA, carrier-grade NAT (Tailscale), multicast, documentation
/// and reserved ranges.
pub fn is_public(ip: IpAddr) -> bool {
    match embedded(ip) {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let special = match ip.octets() {
        [0 | 10 | 127, ..] => true,
        [100, 64..=127, ..] => true, // carrier-grade NAT, used by Tailscale
        [169, 254, ..] => true,
        [168, 63, 129, 16] => true, // Azure's WireServer: public, but every VM there reaches the platform behind it
        [172, 16..=31, ..] => true,
        [192, 0, 0 | 2, _] => true,
        [192, 88, 99, _] => true, // 6to4 relays
        [192, 168, ..] => true,
        [198, 18 | 19, ..] => true, // benchmarking, used by Moat between the VM and the host
        [198, 51, 100, _] => true,
        [203, 0, 113, _] => true,
        [224..=255, ..] => true, // multicast, reserved, broadcast
        _ => false,
    };
    !special
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    match ip.segments() {
        [0x2001, 0..=0x1ff, ..] => false, // protocol assignments, among them Teredo
        [0x2001, 0xdb8, ..] => false,     // documentation
        [0x2002, ..] => false,            // 6to4
        [0x3fff, 0..=0xfff, ..] => false, // documentation
        [first, ..] => (0x2000..0x4000).contains(&first), // global unicast; ULA, link-local and the rest are outside
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        for (ip, want) in [
            ("104.16.0.34", true),
            ("1.1.1.1", true),
            ("100.63.255.255", true),
            ("100.128.0.1", true),
            ("172.32.0.1", true),
            ("223.255.255.255", true),
            ("0.0.0.0", false),
            ("10.1.2.3", false),
            ("100.64.0.1", false),
            ("100.100.100.100", false),
            ("127.0.0.1", false),
            ("169.254.169.254", false),
            ("168.63.129.16", false),
            ("168.63.129.15", true),
            ("168.63.129.17", true),
            ("172.16.0.1", false),
            ("172.31.255.255", false),
            ("192.0.0.1", false),
            ("192.168.1.1", false),
            ("198.18.0.1", false),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
            ("2606:4700::6810:22", true),
            ("2a01:4f8::1", true),
            ("::", false),
            ("::1", false),
            ("::127.0.0.1", false),
            ("::ffff:104.16.0.34", true),
            ("::ffff:127.0.0.1", false),
            ("::ffff:169.254.169.254", false),
            ("::ffff:168.63.129.16", false),
            ("64:ff9b::168.63.129.16", false),
            ("64:ff9b::104.16.0.34", true),
            ("64:ff9b::10.0.0.1", false),
            ("64:ff9b:1::1", false),
            ("2001::1", false),
            ("2001:db8::1", false),
            ("2002:7f00:1::1", false),
            ("3fff::1", false),
            ("fd7a:115c:a1e0::1", false),
            ("fc00::1", false),
            ("fe80::1", false),
            ("ff02::1", false),
        ] {
            assert_eq!(is_public(ip.parse().expect(ip)), want, "{ip}");
        }
    }

    #[test]
    fn networks() {
        for (addr, prefix, ip, want) in [
            // A NAS with an address from the provider's range, in the same network and in another one of the site.
            ("2a02:8070:1:2300::5", 64, "2a02:8070:1:2300::a", true),
            ("2a02:8070:1:2300::5", 64, "2a02:8070:1:23ff::a", true),
            ("2a02:8070:1:2300::5", 128, "2a02:8070:1:2301::a", true),
            ("2a02:8070:1:2300::5", 64, "2a02:8070:1:2400::a", false),
            ("2a02:8070:1:2300::5", 48, "2a02:8070:1:ffff::a", true),
            ("2a02:8070:1:2300::5", 0, "2606:4700::6810:22", false),
            ("93.184.215.10", 24, "93.184.215.200", true),
            ("93.184.215.10", 24, "93.184.216.200", false),
            ("93.184.215.10", 32, "93.184.215.10", true),
            ("93.184.215.10", 32, "93.184.215.11", false),
            ("93.184.215.10", 0, "1.1.1.1", false),
            ("93.184.215.10", 24, "::ffff:93.184.215.200", true),
            ("93.184.215.10", 24, "64:ff9b::93.184.215.200", true),
            ("93.184.215.10", 24, "2a02:8070:1:2300::5", false),
        ] {
            let network = Network::around(addr.parse().expect(addr), prefix);
            assert_eq!(network.contains(ip.parse().expect(ip)), want, "{addr}/{prefix} {ip}");
        }
        let local = local_networks().expect("interfaces");
        let loopback = Ipv4Addr::LOCALHOST.into();
        assert!(local.iter().any(|network| network.contains(loopback)), "{local:?}");
    }
}
