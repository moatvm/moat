//! Who gets in. Every program of the machine can connect to a port at `127.0.0.1`, and so can every website the user has
//! open. So the page needs a key, which it gets for a code from the user's terminal, and requests that a browser sends
//! for other websites are refused. See `docs/web.md`.

use std::fs::File;
use std::io::{self, Read};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use hyper::HeaderMap;
use hyper::header::{AUTHORIZATION, HOST, HeaderName, ORIGIN};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// How long a code can be used.
const CODE_LIFE: Duration = Duration::from_secs(120);
/// How many codes can be used at the same time. The oldest one goes first.
const MAX_CODES: usize = 8;
/// In bytes.
const CODE: usize = 16;
const KEY: usize = 32;

const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// What a browser gets for a code. `key` goes with everything it asks, `proof` with every answer to that: whoever
/// listens at this port when the server has ended does not know it, and the page sends them nothing more.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Key {
    pub key: String,
    pub proof: String,
}

/// Of codes and keys only this is kept. So how long a comparison takes tells nothing about them.
type Hash = [u8; 32];

/// The codes and keys, which are gone with the process.
pub struct Access {
    /// As a browser names this server in `Host`.
    host: String,
    origin: String,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    codes: Vec<(Hash, Instant)>,
    /// With their proofs.
    keys: Vec<(Hash, String)>,
}

/// Why a request is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It is for another server.
    Host,
    /// Another website sends it.
    Site,
    Key,
}

impl Access {
    /// For a server at this port of `127.0.0.1`.
    pub fn new(port: u16) -> Self {
        let host = format!("127.0.0.1:{port}");
        Self {
            origin: format!("http://{host}"),
            host,
            inner: Mutex::default(),
        }
    }

    /// A link with a new code. What is behind the `#` stays in the browser until the page sends it.
    pub fn link(&self) -> io::Result<String> {
        let code = random::<CODE>()?;
        self.add(&code, Instant::now());
        Ok(format!("{}/#{code}", self.origin))
    }

    fn add(&self, code: &str, now: Instant) {
        let codes = &mut self.lock().codes;
        if codes.len() >= MAX_CODES {
            codes.remove(0);
        }
        codes.push((hash(code), now));
    }

    /// A key for a code, which is used up then.
    pub fn key(&self, code: &str) -> io::Result<Option<Key>> {
        self.key_at(code, Instant::now())
    }

    fn key_at(&self, code: &str, now: Instant) -> io::Result<Option<Key>> {
        let (key, proof) = (random::<KEY>()?, random::<KEY>()?);
        let code = hash(code);
        let mut inner = self.lock();
        inner
            .codes
            .retain(|(_, made)| now.saturating_duration_since(*made) < CODE_LIFE);
        let Some(at) = inner.codes.iter().position(|(other, _)| *other == code) else {
            return Ok(None);
        };
        inner.codes.remove(at);
        inner.keys.push((hash(&key), proof.clone()));
        Ok(Some(Key { key, proof }))
    }

    /// Whether the request is for this server. A website can have a name that leads to `127.0.0.1`, and then only this
    /// tells its requests from those of the page.
    pub fn check_host(&self, headers: &HeaderMap) -> Result<(), Refusal> {
        let mut hosts = headers.get_all(HOST).iter();
        match (hosts.next(), hosts.next()) {
            (Some(host), None) if host.as_bytes() == self.host.as_bytes() => Ok(()),
            _ => Err(Refusal::Host),
        }
    }

    /// Whether the page sends the request, as far as the browser says who does.
    pub fn check_site(&self, headers: &HeaderMap) -> Result<(), Refusal> {
        let all_are = |name: HeaderName, value: &str| {
            let mut values = headers.get_all(name).iter();
            values.all(|other| other.as_bytes() == value.as_bytes())
        };
        if all_are(ORIGIN, &self.origin) && all_are(SEC_FETCH_SITE, "same-origin") {
            Ok(())
        } else {
            Err(Refusal::Site)
        }
    }

    /// The proof that belongs to the key of the request.
    pub fn check_key(&self, headers: &HeaderMap) -> Result<String, Refusal> {
        let key = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let key = key.map(hash).ok_or(Refusal::Key)?;
        let inner = self.lock();
        let found = inner.keys.iter().find(|(other, _)| *other == key);
        found.map(|(_, proof)| proof.clone()).ok_or(Refusal::Key)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn hash(text: &str) -> Hash {
    Sha256::digest(text.as_bytes()).into()
}

/// So many random bytes, in hexadecimal digits.
fn random<const BYTES: usize>() -> io::Result<String> {
    let mut bytes = [0; BYTES];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderValue;

    use super::*;

    fn headers(list: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in list {
            headers.append(*name, HeaderValue::from_str(value).expect("a value"));
        }
        headers
    }

    #[test]
    fn a_code_works_once_and_not_for_long() {
        let access = Access::new(4321);
        let link = access.link().expect("a link");
        let code = link.strip_prefix("http://127.0.0.1:4321/#").expect("the address");
        assert_eq!(code.len(), 32);
        for wrong in ["", "0", &code[..31], &code.to_uppercase(), &format!("{code} ")] {
            let is_same = wrong == code;
            assert!(is_same || access.key(wrong).expect("random").is_none(), "{wrong}");
        }
        let Key { key, proof } = access.key(code).expect("random").expect("a key");
        assert_eq!((key.len(), proof.len()), (64, 64));
        assert_ne!(key, proof);
        assert_eq!(access.key(code).expect("random"), None, "it is used up");

        let bearer = format!("Bearer {key}");
        assert_eq!(access.check_key(&headers(&[("authorization", &bearer)])), Ok(proof));
        for wrong in [
            &key,
            "",
            "Bearer ",
            "Bearer 0",
            &format!("Bearer {code}"),
            &format!("Basic {key}"),
        ] {
            let headers = headers(&[("authorization", wrong)]);
            assert_eq!(access.check_key(&headers), Err(Refusal::Key), "{wrong}");
        }
        assert_eq!(access.check_key(&HeaderMap::new()), Err(Refusal::Key));
        // Another start of the program knows nothing of it.
        let later = Access::new(4321);
        assert!(later.check_key(&headers(&[("authorization", &bearer)])).is_err());

        let start = Instant::now();
        for (seconds, works) in [(119, true), (120, false)] {
            access.add("a code", start);
            let key = access.key_at("a code", start + Duration::from_secs(seconds));
            assert_eq!(key.expect("random").is_some(), works, "after {seconds} s");
        }
    }

    #[test]
    fn only_so_many_codes_are_kept() {
        let access = Access::new(1);
        let now = Instant::now();
        for code in 0..=MAX_CODES {
            access.add(&code.to_string(), now);
        }
        assert_eq!(access.key("0").expect("random"), None);
        assert!(access.key("1").expect("random").is_some());
    }

    #[test]
    fn other_websites_are_refused() {
        let access = Access::new(4321);
        let host = |hosts: &[&str]| {
            let list: Vec<_> = hosts.iter().map(|&host| ("host", host)).collect();
            access.check_host(&headers(&list))
        };
        assert_eq!(host(&["127.0.0.1:4321"]), Ok(()));
        for wrong in [
            &[][..],
            &["127.0.0.1"],
            &["127.0.0.1:4322"],
            &["localhost:4321"],
            // A name that leads here.
            &["evil.example:4321"],
            &["127.0.0.1:4321.evil.example"],
            &["127.0.0.1:4321", "evil.example"],
        ] {
            assert_eq!(host(wrong), Err(Refusal::Host), "{wrong:?}");
        }

        let own = "http://127.0.0.1:4321";
        for (list, is_ours) in [
            (&[][..], true),
            (&[("origin", own), ("sec-fetch-site", "same-origin")], true),
            (&[("origin", "null")], false),
            (&[("origin", "http://127.0.0.1:4322")], false),
            (&[("origin", "https://evil.example")], false),
            (&[("origin", own), ("origin", "https://evil.example")], false),
            (&[("sec-fetch-site", "cross-site")], false),
            // Another port of this machine.
            (&[("sec-fetch-site", "same-site")], false),
            // The user has typed the address, or something has opened it.
            (&[("sec-fetch-site", "none")], false),
        ] {
            assert_eq!(access.check_site(&headers(list)).is_ok(), is_ours, "{list:?}");
        }
    }
}
