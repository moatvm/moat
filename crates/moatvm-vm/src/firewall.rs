//! The nftables rules in a VM's network namespace. `docs/vm.md` says what each part is for.

#![cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only the Linux backend has nftables")
)]

use serde::Deserialize;

use crate::config::{GUEST_MAC, TAP};
use crate::{GUEST_ADDRESS, HOST_ADDRESS};

/// The packet log group that denied packets go to. It is only seen in the VM's namespace.
pub const LOG_GROUP: u16 = 1;
/// The log prefixes, which say why a packet was stopped.
pub const PREFIX_DENIED: &str = "denied";
pub const PREFIX_SPOOFED: &str = "spoofed";

/// The rules as a script for `nft -f`.
///
/// Everything is decided in prerouting, before the kernel looks for a route: a packet to an address there is no route
/// to would otherwise disappear without being counted or logged. The input and forward chains say it once more.
pub fn rules() -> String {
    format!(
        r#"table inet moat {{
	counter {PREFIX_DENIED} {{ }}
	counter {PREFIX_SPOOFED} {{ }}
	counter ipv6 {{ }}

	chain check_source {{
		type filter hook prerouting priority raw; policy accept;
		iifname != "{TAP}" drop
		meta nfproto ipv6 counter name ipv6 drop
		ether saddr != {GUEST_MAC} goto drop_spoofed
		ip saddr != {GUEST_ADDRESS} goto drop_spoofed
	}}

	chain to_services {{
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport {{ 53, 80, 443 }} redirect
		udp dport 53 redirect
	}}

	chain from_guest {{
		type filter hook prerouting priority filter; policy drop;
		ct state established accept
		ct state new ip daddr {HOST_ADDRESS} tcp dport {{ 80, 443, 3128 }} ct count over 4096 goto deny
		ct state new ip daddr {HOST_ADDRESS} tcp dport 53 ct count over 512 goto deny
		ct state new ip daddr {HOST_ADDRESS} udp dport 53 ct count over 4096 goto deny
		ct state new ip daddr {HOST_ADDRESS} tcp dport {{ 53, 80, 443, 3128 }} accept
		ct state new ip daddr {HOST_ADDRESS} udp dport 53 accept
		goto deny
	}}

	chain deny {{
		counter name {PREFIX_DENIED}
		limit rate 20/second burst 100 packets log prefix "{PREFIX_DENIED}" group {LOG_GROUP} snaplen 128
		meta l4proto tcp reject with tcp reset
		reject with icmp type admin-prohibited
	}}

	chain drop_spoofed {{
		counter name {PREFIX_SPOOFED}
		limit rate 20/second burst 100 packets log prefix "{PREFIX_SPOOFED}" group {LOG_GROUP} snaplen 128
		drop
	}}

	chain to_host {{
		type filter hook input priority filter; policy drop;
		iifname "{TAP}" ip saddr {GUEST_ADDRESS} ip daddr {HOST_ADDRESS} tcp dport {{ 53, 80, 443, 3128 }} accept
		iifname "{TAP}" ip saddr {GUEST_ADDRESS} ip daddr {HOST_ADDRESS} udp dport 53 accept
	}}

	chain forwarded {{
		type filter hook forward priority filter; policy drop;
	}}
}}
"#
    )
}

/// How many packets of the guest the firewall has stopped so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Packets to somewhere the guest may not go, or more connections than it may have.
    pub denied: u64,
    /// Packets with a source address that is not the guest's.
    pub spoofed: u64,
    /// IPv6 packets. Every kernel sends some by itself, so a few mean nothing.
    pub ipv6: u64,
}

impl Counters {
    /// Reads the output of `nft -j list counters`.
    pub fn parse(json: &[u8]) -> serde_json::Result<Self> {
        #[derive(Deserialize)]
        struct Output {
            nftables: Vec<Item>,
        }
        #[derive(Deserialize)]
        struct Item {
            counter: Option<Counter>,
        }
        #[derive(Deserialize)]
        struct Counter {
            name: String,
            packets: u64,
        }
        let output: Output = serde_json::from_slice(json)?;
        let mut out = Self::default();
        for counter in output.nftables.into_iter().filter_map(|i| i.counter) {
            match counter.name.as_str() {
                PREFIX_DENIED => out.denied = counter.packets,
                PREFIX_SPOOFED => out.spoofed = counter.packets,
                "ipv6" => out.ipv6 = counter.packets,
                _ => {}
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters() {
        let json = br#"{"nftables": [
            {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
            {"counter": {"family": "inet", "name": "denied", "table": "moat", "handle": 3, "packets": 7, "bytes": 420}},
            {"counter": {"family": "inet", "name": "ipv6", "table": "moat", "handle": 5, "packets": 2, "bytes": 96}}]}"#;
        let want = Counters {
            denied: 7,
            spoofed: 0,
            ipv6: 2,
        };
        assert_eq!(Counters::parse(json).expect("valid"), want);
        assert!(Counters::parse(b"").is_err());
    }

    /// What the rules must never contain, whatever else changes: a way to another interface.
    #[test]
    fn no_way_out() {
        let rules = rules();
        for word in ["masquerade", "snat", "dnat to", "oifname", "policy accept;\n\t\taccept"] {
            assert!(!rules.contains(word), "{word:?} in the rules");
        }
        assert_eq!(
            rules.matches("policy drop").count(),
            3,
            "guest, input and forward drop by default"
        );
    }
}
