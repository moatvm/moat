//! What the policy looks at in a request.

use crate::HostName;

/// An HTTP request, as far as the policy is concerned.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub host: &'a HostName,
    /// Whether it came over TLS (and leaves over TLS).
    pub encrypted: bool,
    pub method: &'a str,
    pub path: &'a RequestPath,
    /// The query, without the `?` and not decoded.
    pub query: Option<&'a str>,
}

impl Request<'_> {
    pub(crate) fn reads(&self) -> bool {
        matches!(self.method, "GET" | "HEAD")
    }
}

/// The path of a request in the form rules are matched against: percent-decoded, repeated slashes as one.
///
/// Servers disagree on what an encoded slash, a double slash or `..` means. Deny rules must hold for all of them, so
/// the first two are taken for a plain slash, and a path with `.` or `..` in it is no path at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestPath(String);

impl RequestPath {
    /// Decodes `path` (without the query). `None` if it does not start with `/`, is not valid percent-encoded UTF-8, or
    /// has a control character, a backslash or a `.` or `..` segment in it.
    pub fn parse(path: &str) -> Option<Self> {
        if !path.starts_with('/') {
            return None;
        }
        let mut bytes = Vec::with_capacity(path.len());
        let mut rest = path.bytes();
        while let Some(byte) = rest.next() {
            let decoded = match byte {
                b'%' => {
                    let mut digit = || char::from(rest.next()?).to_digit(16);
                    u8::try_from(digit()? * 16 + digit()?).ok()?
                }
                other => other,
            };
            if !(decoded == b'/' && bytes.last() == Some(&b'/')) {
                bytes.push(decoded);
            }
        }
        let decoded = String::from_utf8(bytes).ok()?;
        if decoded.contains(|c: char| c.is_control() || c == '\\') || decoded.split('/').any(is_dots) {
            return None;
        }
        Some(Self(decoded))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The path for a URL, in the one spelling that every path with this meaning has: only letters, digits, `-._~` and
    /// slashes are not percent-encoded.
    pub fn encode(&self) -> String {
        let mut encoded = String::with_capacity(self.0.len());
        for byte in self.0.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
                encoded.push(char::from(byte));
            } else {
                encoded.push_str(&format!("%{byte:02X}"));
            }
        }
        encoded
    }

    /// The segments after the leading slash.
    pub(crate) fn segments(&self) -> impl Iterator<Item = &str> {
        self.0[1..].split('/')
    }
}

/// `.` and `..`, also with a parameter (`..;x`), which some servers cut off before they resolve the path.
fn is_dots(segment: &str) -> bool {
    matches!(segment.split(';').next(), Some("." | ".."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_spelling() {
        for (paths, want) in [
            (
                &["/simple/six/", "//simple///six//", "/simple%2Fsi%78/", "/%73imple/six/"][..],
                "/simple/six/",
            ),
            (&["/a+b c", "/a%2bb%20c"][..], "/a%2Bb%20c"),
            (&["/\u{e4}", "/%C3%a4"][..], "/%C3%A4"),
            (&["/"][..], "/"),
        ] {
            for path in paths {
                assert_eq!(RequestPath::parse(path).expect(path).encode(), want, "{path}");
            }
        }
    }

    #[test]
    fn paths() {
        for (input, want) in [
            ("/", Some("/")),
            ("/a/b", Some("/a/b")),
            ("/a/b/", Some("/a/b/")),
            ("/@scope%2fname", Some("/@scope/name")),
            ("/%76%31/files", Some("/v1/files")),
            ("//v1//files", Some("/v1/files")),
            ("/v1/%2Ffiles", Some("/v1/files")),
            ("/a%252fb", Some("/a%2fb")),
            ("/b%C3%BCcher", Some("/bücher")),
            ("/a..b/...", Some("/a..b/...")),
            ("/a;b", Some("/a;b")),
            ("", None),
            ("*", None),
            ("a", None),
            ("/a/../b", None),
            ("/a/%2e%2E/b", None),
            ("/a%2f..%2fb", None),
            ("/a/./b", None),
            ("/a/..", None),
            ("/a/..;x/b", None),
            ("/a\\b", None),
            ("/a%5cb", None),
            ("/a%00", None),
            ("/a%0d%0ab", None),
            ("/a%ff", None),
            ("/a%", None),
            ("/a%2", None),
            ("/a%zz", None),
            ("/a%+1", None),
        ] {
            assert_eq!(
                RequestPath::parse(input).as_ref().map(RequestPath::as_str),
                want,
                "{input:?}"
            );
        }
    }
}
