//! Path patterns of rules.

use std::fmt::{self, Write};

use crate::RequestPath;

/// How much of a long pattern is shown, of its start and of its end.
const SHOWN: (usize, usize) = (150, 50);

/// What the `path` of a rule matches: a literal path in which `*` stands for one segment, optionally ending in `/**`
/// for everything below.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathPattern {
    segments: Vec<Segment>,
    below: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Any,
}

impl PathPattern {
    /// Parses a pattern. `None` if it does not start with `/`, or has a `*` that is not a whole segment, a `**` that is
    /// not the last one, an empty, `.` or `..` segment, a query or a percent-encoding (patterns are matched against
    /// the decoded path).
    pub fn parse(pattern: &str) -> Option<Self> {
        let rest = pattern.strip_prefix('/')?;
        let (rest, below) = match rest.strip_suffix("**") {
            Some("") => {
                return Some(Self {
                    segments: Vec::new(),
                    below: true,
                });
            }
            Some(head) => (head.strip_suffix('/')?, true),
            None => (rest, false),
        };
        let count = rest.split('/').count();
        let segments = rest
            .split('/')
            .enumerate()
            .map(|(i, segment)| match segment {
                "*" => Some(Segment::Any),
                // `/` alone and a trailing slash are paths of their own.
                "" if i + 1 == count && !below => Some(Segment::Literal(String::new())),
                "" | "." | ".." => None,
                _ if segment.contains(['*', '?', '#', '%', '\\']) || segment.contains(char::is_control) => None,
                _ => Some(Segment::Literal(segment.to_owned())),
            })
            .collect::<Option<_>>()?;
        Some(Self { segments, below })
    }

    /// Whether `path` matches. It has to be a [`RequestPath`], because rules cannot be applied to a raw path:
    /// `/public/../admin` and `//admin` would get around them.
    pub fn matches(&self, path: &RequestPath) -> bool {
        let mut actual = path.segments();
        for segment in &self.segments {
            match (segment, actual.next()) {
                (Segment::Literal(want), Some(got)) if want == got => {}
                (Segment::Any, Some(got)) if !got.is_empty() => {}
                _ => return false,
            }
        }
        // `/v1/**` is everything below `/v1`, not `/v1` itself; `/**` is everything.
        if self.below {
            self.segments.is_empty() || actual.next().is_some()
        } else {
            actual.next().is_none()
        }
    }
}

impl fmt::Display for PathPattern {
    /// For people: everything but visible ASCII is percent-encoded, as in a URL, and a long pattern is cut in the
    /// middle: the end says whether it is about everything below.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = String::new();
        for segment in &self.segments {
            text.push('/');
            match segment {
                Segment::Any => text.push('*'),
                Segment::Literal(literal) => {
                    for byte in literal.bytes() {
                        if byte.is_ascii_graphic() {
                            text.push(char::from(byte));
                        } else {
                            write!(text, "%{byte:02X}")?;
                        }
                    }
                }
            }
        }
        if self.below {
            text.push_str("/**");
        }
        match (text.get(..SHOWN.0), text.get(text.len().saturating_sub(SHOWN.1)..)) {
            (Some(start), Some(end)) if text.len() > SHOWN.0 + SHOWN.1 => write!(f, "{start}...{end}"),
            _ => f.write_str(&text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching() {
        for (pattern, path, want) in [
            ("/", "/", true),
            ("/", "/a", false),
            ("/v1/charges", "/v1/charges", true),
            ("/v1/charges", "/v1/charges/", false),
            ("/v1/charges", "/v1/charges/1", false),
            ("/v1/charges", "/V1/charges", false),
            ("/v1/", "/v1/", true),
            ("/v1/", "/v1", false),
            ("/v1/*", "/v1/a", true),
            ("/v1/*", "/v1/", false),
            ("/v1/*", "/v1/a/b", false),
            ("/v1/*/refund", "/v1/a/refund", true),
            ("/v1/**", "/v1/a", true),
            ("/v1/**", "/v1/a/b/c", true),
            ("/v1/**", "/v1", false),
            ("/v1/**", "/v10/a", false),
            ("/**", "/", true),
            ("/**", "/a/b", true),
        ] {
            let parsed = PathPattern::parse(pattern).expect(pattern);
            let path = RequestPath::parse(path).expect(path);
            assert_eq!(parsed.matches(&path), want, "{pattern} {path:?}");
        }
    }

    /// Other ways to write a path a rule denies, or to leave one it allows. `None`: refused before any rule is asked.
    #[test]
    fn cannot_be_bypassed() {
        for (pattern, path, want) in [
            ("/public/**", "/public/../admin/keys", None),
            ("/public/**", "/public/%2e%2e/admin/keys", None),
            ("/public/**", "/public/..%2fadmin/keys", None),
            ("/public/**", "/public%2f..%2Fadmin/keys", None),
            ("/public/**", "/public/..\\admin/keys", None),
            ("/public/**", "/public/..%5cadmin/keys", None),
            ("/public/**", "/public/..;/admin/keys", None),
            ("/private/**", "//private/x", Some(true)),
            ("/private/**", "/%2fprivate/x", Some(true)),
            ("/private/**", "/private//x", Some(true)),
            ("/private/**", "/private%2Fx", Some(true)),
            ("/private/**", "/%70rivate/x", Some(true)),
            ("/private/**", "/./private/x", None),
            ("/private/**", "/public/../private/x", None),
            ("/private/**", "/private/x%00", None),
        ] {
            let parsed = PathPattern::parse(pattern).expect(pattern);
            let got = RequestPath::parse(path).map(|path| parsed.matches(&path));
            assert_eq!(got, want, "{pattern} {path}");
        }
    }

    #[test]
    fn invalid_patterns() {
        for bad in [
            "", "v1", "/v1**", "/**/a", "/a*", "/a//b", "/a/../b", "/./a", "/a?b=c", "/a#b", "/a%2fb", "/a\\b", "//**",
        ] {
            assert_eq!(PathPattern::parse(bad), None, "{bad:?}");
        }
    }
}
