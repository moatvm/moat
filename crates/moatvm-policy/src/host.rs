//! Host names and the patterns that match them.

use std::fmt;

/// A DNS name with at least two labels, in lower case and without the trailing dot.
///
/// Everything the policy compares goes through this type, so that `GitHub.com.` from a DNS query, an SNI and a
/// `Host` header are the same name. IP addresses are not host names: a policy is about names, and an address would be
/// a way around it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostName(String);

impl HostName {
    /// Parses a name. `None` if it is not a host name in ASCII form (`xn--` for international names).
    pub fn parse(name: &str) -> Option<Self> {
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.len() > 253 || !name.split('.').all(is_label) {
            return None;
        }
        // The last label starts with a letter: that excludes `10.0.0.1`, `10.1` and `0x7f.1`, which some resolvers
        // take for an address.
        let (_, tld) = name.rsplit_once('.')?;
        if !tld.starts_with(|c: char| c.is_ascii_alphabetic()) {
            return None;
        }
        Some(Self(name.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Letters, digits, `-` and `_` (which is not allowed in a host name, but occurs in real ones).
fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// What the `host` of a rule matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostPattern {
    /// `example.com`: this name and nothing else.
    Exact(HostName),
    /// `*.example.com`: every name below `example.com`, at any depth, but not `example.com` itself.
    Below(HostName),
}

impl HostPattern {
    /// Parses a pattern. `None` if it is neither a host name nor `*.` and a host name.
    pub fn parse(pattern: &str) -> Option<Self> {
        match pattern.strip_prefix("*.") {
            Some(base) => HostName::parse(base).map(Self::Below),
            None => HostName::parse(pattern).map(Self::Exact),
        }
    }

    pub fn matches(&self, host: &HostName) -> bool {
        match self {
            Self::Exact(name) => name == host,
            Self::Below(base) => host
                .as_str()
                .strip_suffix(base.as_str())
                .is_some_and(|rest| rest.ends_with('.')),
        }
    }
}

impl fmt::Display for HostPattern {
    /// As it is written in a policy.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(name) => name.fmt(f),
            Self::Below(base) => write!(f, "*.{base}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let long_label = "a".repeat(64);
        let long_name = format!("{}example.com", "a.".repeat(122));
        for (input, want) in [
            ("example.com", Some("example.com")),
            ("GitHub.COM.", Some("github.com")),
            ("xn--bcher-kva.example", Some("xn--bcher-kva.example")),
            ("_dmarc.example.com", Some("_dmarc.example.com")),
            ("", None),
            (".", None),
            ("localhost", None),
            ("com.", None),
            ("example.com..", None),
            (".example.com", None),
            ("a..example.com", None),
            ("bücher.example", None),
            ("-a.example.com", None),
            ("a-.example.com", None),
            ("exa mple.com", None),
            ("example.com:443", None),
            ("user@example.com", None),
            ("*.example.com", None),
            ("a\\.example.com", None),
            ("127.0.0.1", None),
            ("127.1", None),
            ("0x7f.0x1", None),
            ("[::1]", None),
            (&format!("{long_label}.com"), None),
            (&long_name, None),
        ] {
            assert_eq!(HostName::parse(input).as_ref().map(HostName::as_str), want, "{input:?}");
        }
    }

    #[test]
    fn patterns() {
        for (pattern, host, want) in [
            ("example.com", "example.com", true),
            ("Example.com", "example.COM.", true),
            ("example.com", "www.example.com", false),
            ("*.example.com", "www.example.com", true),
            ("*.example.com", "a.b.example.com", true),
            ("*.example.com", "example.com", false),
            ("*.example.com", "badexample.com", false),
            ("*.example.com", "example.com.evil.net", false),
        ] {
            let pattern = HostPattern::parse(pattern).expect(pattern);
            let host = HostName::parse(host).expect(host);
            assert_eq!(pattern.matches(&host), want, "{pattern:?} {host}");
        }
        for bad in [
            "*",
            "*.com",
            "*.",
            "a.*.com",
            "*example.com",
            "**.example.com",
            "10.0.0.1",
        ] {
            assert_eq!(HostPattern::parse(bad), None, "{bad:?}");
        }
    }
}
