//! Credentials the VM never sees, and the check that it uses no others.

use std::fmt;

use hyper::header::{AUTHORIZATION, COOKIE, HeaderMap, HeaderName, HeaderValue};
use moatvm_policy::HostName;

const API_KEY: HeaderName = HeaderName::from_static("x-api-key");
const BEARER: &[u8] = b"Bearer ";

/// A credential for one host. The VM has the placeholder, the proxy puts in the value.
#[derive(Clone)]
pub struct Secret {
    host: HostName,
    placeholder: String,
    value: String,
}

impl Secret {
    /// `None` if the placeholder is empty or one of the two cannot be in a header.
    pub fn new(host: HostName, placeholder: String, value: String) -> Option<Self> {
        let valid = |text: &str| !text.is_empty() && HeaderValue::from_str(text).is_ok();
        (valid(&placeholder) && valid(&value)).then_some(Self {
            host,
            placeholder,
            value,
        })
    }

    /// The header value with the real credential, if `header` is exactly the placeholder, alone or as a bearer token.
    fn fill(&self, header: &[u8]) -> Option<HeaderValue> {
        let filled = match header.strip_prefix(BEARER) {
            Some(token) if token == self.placeholder.as_bytes() => [BEARER, self.value.as_bytes()].concat(),
            None if header == self.placeholder.as_bytes() => self.value.clone().into_bytes(),
            _ => return None,
        };
        let mut value = HeaderValue::from_bytes(&filled).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

/// Shows no value, so that it cannot end up in a log by accident.
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

pub struct Secrets(pub Vec<Secret>);

impl Secrets {
    pub fn has(&self, host: &HostName) -> bool {
        self.0.iter().any(|secret| secret.host == *host)
    }

    /// Replaces the placeholders for `host` in the headers that carry credentials. An error if one of them holds
    /// anything else: that would be a credential from inside the VM, for an account that is not the user's.
    pub fn seal(&self, headers: &mut HeaderMap, host: &HostName) -> Result<(), String> {
        for name in [AUTHORIZATION, API_KEY, COOKIE] {
            let mut values = headers.get_all(&name).iter();
            let Some(value) = values.next() else {
                continue;
            };
            let filled = match values.next() {
                Some(_) => None,
                None => self
                    .0
                    .iter()
                    .filter(|secret| secret.host == *host)
                    .find_map(|s| s.fill(value.as_bytes())),
            };
            match filled {
                Some(filled) => headers.insert(&name, filled),
                None => {
                    return Err(format!(
                        "the header {name} holds a credential that is not the session's"
                    ));
                }
            };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_headers() {
        let host = |name: &str| HostName::parse(name).expect(name);
        let secret = |name: &str, placeholder: &str, value: &str| {
            Secret::new(host(name), placeholder.into(), value.into()).expect("valid secret")
        };
        let secrets = Secrets(vec![
            secret("api.anthropic.com", "moat-placeholder", "sk-real"),
            secret("api.example.com", "moat-other", "real-other"),
        ]);
        for (on, headers, want) in [
            ("api.anthropic.com", &[][..], Some(&[][..])),
            (
                "api.anthropic.com",
                &[("x-api-key", "moat-placeholder")],
                Some(&[("x-api-key", "sk-real")]),
            ),
            (
                "api.anthropic.com",
                &[("authorization", "Bearer moat-placeholder"), ("accept", "a")],
                Some(&[("authorization", "Bearer sk-real"), ("accept", "a")]),
            ),
            ("api.anthropic.com", &[("x-api-key", "sk-attacker")], None),
            ("api.anthropic.com", &[("x-api-key", "")], None),
            ("api.anthropic.com", &[("x-api-key", "moat-placeholder2")], None),
            (
                "api.anthropic.com",
                &[("authorization", "Basic moat-placeholder")],
                None,
            ),
            // The session's key next to another one: which of them counts is up to the server.
            (
                "api.anthropic.com",
                &[
                    ("x-api-key", "moat-placeholder"),
                    ("authorization", "Bearer sk-attacker"),
                ],
                None,
            ),
            (
                "api.anthropic.com",
                &[("x-api-key", "moat-placeholder"), ("x-api-key", "sk-attacker")],
                None,
            ),
            ("api.anthropic.com", &[("cookie", "session=attacker")], None),
            // A placeholder of another host is as foreign as any other key.
            ("api.anthropic.com", &[("x-api-key", "moat-other")], None),
            (
                "registry.npmjs.org",
                &[("authorization", "Bearer moat-placeholder")],
                None,
            ),
            ("registry.npmjs.org", &[("accept", "a")], Some(&[("accept", "a")])),
        ] {
            let mut map = HeaderMap::new();
            for (name, value) in headers {
                map.append(*name, HeaderValue::from_static(value));
            }
            let sealed = secrets.seal(&mut map, &host(on));
            match want {
                None => {
                    let err = sealed.expect_err("foreign credential");
                    assert!(!err.contains("attacker") && !err.contains("sk-real"), "{err}");
                }
                Some(want) => {
                    sealed.expect("sealed");
                    let mut wanted = HeaderMap::new();
                    for (name, value) in want {
                        wanted.append(*name, HeaderValue::from_static(value));
                    }
                    assert_eq!(map, wanted, "{on} {headers:?}");
                }
            }
        }
        assert!(!format!("{:?}", secrets.0).contains("real"), "Debug shows a value");
    }

    #[test]
    fn invalid_secrets() {
        let host = HostName::parse("api.example.com").expect("host");
        for (placeholder, value) in [
            ("", "value"),
            ("placeholder", ""),
            ("placeholder", "a\nb"),
            ("a\nb", "value"),
        ] {
            assert!(Secret::new(host.clone(), placeholder.into(), value.into()).is_none());
        }
    }
}
