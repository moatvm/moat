//! The `moat.*` parameters on the kernel command line, and the files under `/etc` that follow from them.

use std::net::Ipv4Addr;

/// The guest's setup, as the host wrote it on the kernel command line. Nothing in it is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    /// `moat.hostname`, `moat` if missing.
    pub hostname: String,
    /// `moat.ip`: address and prefix length of the network interface. Without it only loopback comes up.
    pub address: Option<(Ipv4Addr, u8)>,
    /// `moat.gw`: where the default route goes.
    pub gateway: Option<Ipv4Addr>,
    /// `moat.dns`: the name server.
    pub dns: Option<Ipv4Addr>,
    /// `moat.scratch`: the disk for everything that is written. Without it the root disk itself is made writable.
    pub scratch: Option<String>,
}

impl Params {
    /// Reads the parameters from the content of `/proc/cmdline`.
    ///
    /// An unknown `moat.*` parameter is an error: host and guest come from the same build.
    pub fn parse(cmdline: &str) -> Result<Self, String> {
        let mut params = Self {
            hostname: "moat".to_owned(),
            address: None,
            gateway: None,
            dns: None,
            scratch: None,
        };
        for word in cmdline.split_ascii_whitespace() {
            let Some(param) = word.strip_prefix("moat.") else {
                continue;
            };
            let (name, value) = param.split_once('=').unwrap_or((param, ""));
            let invalid = || format!("invalid kernel parameter {word:?}");
            match name {
                "hostname" if is_hostname(value) => params.hostname = value.to_owned(),
                "ip" => params.address = Some(parse_cidr(value).ok_or_else(invalid)?),
                "gw" => params.gateway = Some(value.parse().map_err(|_| invalid())?),
                "dns" => params.dns = Some(value.parse().map_err(|_| invalid())?),
                "scratch" if is_disk(value) => params.scratch = Some(value.to_owned()),
                _ => return Err(invalid()),
            }
        }
        if params.gateway.is_some() && params.address.is_none() {
            return Err("kernel parameter moat.gw needs moat.ip".to_owned());
        }
        Ok(params)
    }

    /// The content of `/etc/hosts`.
    pub fn hosts_file(&self) -> String {
        let own = self.address.map_or(Ipv4Addr::new(127, 0, 1, 1), |(address, _)| address);
        format!(
            "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n{own}\t{}\n",
            self.hostname
        )
    }

    /// The content of `/etc/resolv.conf`, if there is a name server.
    pub fn resolv_conf(&self) -> Option<String> {
        self.dns.map(|dns| format!("nameserver {dns}\n"))
    }
}

fn parse_cidr(value: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, prefix) = value.split_once('/')?;
    let prefix = prefix.parse().ok().filter(|prefix| *prefix <= 32)?;
    Some((address.parse().ok()?, prefix))
}

fn is_disk(value: &str) -> bool {
    matches!(value.strip_prefix("/dev/vd").map(str::as_bytes), Some([b'a'..=b'z']))
}

/// One label of RFC 1123.
fn is_hostname(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_its_own_parameters_only() {
        let params = Params::parse(
            "console=ttyS0 reboot=k panic=1 init=/sbin/moat-init moat.ip=198.18.0.2/30 moat.gw=198.18.0.1 \
             moat.dns=198.18.0.1 moat.scratch=/dev/vdb moat.hostname=fix-tests\n",
        )
        .expect("valid");
        assert_eq!(
            params,
            Params {
                hostname: "fix-tests".to_owned(),
                address: Some((Ipv4Addr::new(198, 18, 0, 2), 30)),
                gateway: Some(Ipv4Addr::new(198, 18, 0, 1)),
                dns: Some(Ipv4Addr::new(198, 18, 0, 1)),
                scratch: Some("/dev/vdb".to_owned()),
            }
        );
        assert_eq!(
            params.hosts_file(),
            "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n198.18.0.2\tfix-tests\n"
        );
        assert_eq!(params.resolv_conf().as_deref(), Some("nameserver 198.18.0.1\n"));
    }

    #[test]
    fn everything_is_optional() {
        let params = Params::parse("quiet").expect("valid");
        assert_eq!(params.hostname, "moat");
        assert_eq!((params.address, params.gateway, params.dns), (None, None, None));
        assert!(params.hosts_file().contains("127.0.1.1\tmoat\n"));
        assert_eq!(params.resolv_conf(), None);
    }

    #[test]
    fn mistakes_stop_the_boot() {
        for cmdline in [
            "moat.ip=198.18.0.2",
            "moat.ip=198.18.0.2/33",
            "moat.ip=fd00::2/64",
            "moat.ip=198.18.0.2/30 moat.gw=",
            "moat.gw=198.18.0.1",
            "moat.dns=dns.example",
            "moat.scratch=",
            "moat.scratch=vdb",
            "moat.scratch=/dev/vdb1",
            "moat.scratch=/dev/../etc",
            "moat.hostname=",
            "moat.hostname=a.b",
            "moat.hostname=-a",
            "moat.hostnam=a",
            "moat.",
        ] {
            assert!(Params::parse(cmdline).is_err(), "{cmdline}");
        }
    }
}
