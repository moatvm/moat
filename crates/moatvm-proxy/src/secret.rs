//! Credentials the VM never sees, and the check that it uses no others.

use std::fmt;

use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use moatvm_policy::HostName;

use crate::plain;

const BEARER: &[u8] = b"Bearer ";

/// A credential for one header of the requests to one host. The VM has the placeholder, the proxy puts in the value.
#[derive(Clone)]
pub struct Secret {
    host: HostName,
    header: HeaderName,
    placeholder: String,
    value: String,
}

impl Secret {
    /// `header` is where the host expects it, such as `x-api-key` or `authorization`. A host that takes it in more than
    /// one gets a secret for each. `None` if that is not the name of a header, the placeholder is empty or one of the
    /// two cannot be in a header.
    pub fn new(host: HostName, header: &str, placeholder: String, value: String) -> Option<Self> {
        let header = header.parse().ok()?;
        let valid = |text: &str| !text.is_empty() && HeaderValue::from_str(text).is_ok();
        (valid(&placeholder) && valid(&value)).then_some(Self {
            host,
            header,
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
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

pub struct Secrets(pub Vec<Secret>);

impl Secrets {
    pub fn has(&self, host: &HostName) -> bool {
        self.0.iter().any(|secret| secret.host == *host)
    }

    /// Replaces the placeholders for `host`, each in the header of its secret. An error if one of these headers, or
    /// another one that carries credentials, holds anything else: that would be a credential from inside the VM, for an
    /// account that is not the user's.
    pub fn seal(&self, headers: &mut HeaderMap, host: &HostName) -> Result<(), String> {
        let of_host = || self.0.iter().filter(|secret| secret.host == *host);
        let names: Vec<_> = headers
            .keys()
            .filter(|name| is_credential(name) || of_host().any(|secret| plain(&secret.header) == plain(name)))
            .cloned()
            .collect();
        for name in names {
            let mut values = headers.get_all(&name).iter();
            let Some(value) = values.next() else {
                continue;
            };
            let filled = match values.next() {
                Some(_) => None,
                None => of_host()
                    .filter(|secret| secret.header == name)
                    .find_map(|secret| secret.fill(value.as_bytes())),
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

/// Whether a header carries a credential, by its name: `Authorization`, `Cookie`, and what services make up themselves,
/// such as `PRIVATE-TOKEN` (GitLab), `X-Goog-Api-Key` or `X-Auth-Key` (Cloudflare). There is no complete list, so this
/// can miss one with an unusual name.
fn is_credential(name: &HeaderName) -> bool {
    let name = plain(name);
    matches!(name.as_str(), "authorization" | "cookie")
        || ["token", "key", "secret", "password", "credential", "credentials"]
            .iter()
            .any(|end| name.ends_with(end))
            // Not a credential, but a number a client makes up to repeat a request safely.
            && name != "idempotency-key"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_headers() {
        let host = |name: &str| HostName::parse(name).expect(name);
        let secret = |name: &str, header: &str, placeholder: &str, value: &str| {
            Secret::new(host(name), header, placeholder.into(), value.into()).expect("valid secret")
        };
        let secrets = Secrets(vec![
            secret("api.anthropic.com", "x-api-key", "moat-placeholder", "sk-real"),
            secret("api.anthropic.com", "Authorization", "moat-placeholder", "sk-real"),
            secret("api.example.com", "x-custom", "moat-other", "real-other"),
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
            // Other headers for credentials, also with the placeholder, which belongs into the header of its secret.
            ("api.example.com", &[("private-token", "attacker")], None),
            ("api.example.com", &[("private_token", "attacker")], None),
            ("api.example.com", &[("x-goog-api-key", "attacker")], None),
            ("api.example.com", &[("x-auth-key", "attacker")], None),
            ("api.example.com", &[("x-api-key", "moat-other")], None),
            ("api.example.com", &[("x-custom", "attacker")], None),
            // In another spelling, also with the placeholder: the key belongs only into the header of its secret.
            ("api.example.com", &[("x_custom", "attacker")], None),
            ("api.example.com", &[("x.custom", "attacker")], None),
            ("api.example.com", &[("x_custom", "moat-other")], None),
            (
                "api.example.com",
                &[("x-custom", "moat-other"), ("x_custom", "attacker")],
                None,
            ),
            ("api.example.com", &[("private.token", "attacker")], None),
            (
                "api.example.com",
                &[("x-custom", "moat-other"), ("idempotency-key", "1")],
                Some(&[("x-custom", "real-other"), ("idempotency-key", "1")]),
            ),
            // Headers of Claude Code and npm that only sound like it.
            (
                "api.anthropic.com",
                &[("x-claude-code-session-id", "1"), ("npm-auth-type", "web")],
                Some(&[("x-claude-code-session-id", "1"), ("npm-auth-type", "web")]),
            ),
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
        for (header, placeholder, value) in [
            ("", "placeholder", "value"),
            ("x api key", "placeholder", "value"),
            ("x-api-key", "", "value"),
            ("x-api-key", "placeholder", ""),
            ("x-api-key", "placeholder", "a\nb"),
            ("x-api-key", "a\nb", "value"),
        ] {
            assert!(Secret::new(host.clone(), header, placeholder.into(), value.into()).is_none());
        }
    }
}
