//! Path patterns of rules.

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

    /// Whether `path`, percent-decoded and without the query, matches.
    pub fn matches(&self, path: &str) -> bool {
        let Some(rest) = path.strip_prefix('/') else {
            return false;
        };
        let mut actual = rest.split('/');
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
            ("/**", "a", false),
        ] {
            let parsed = PathPattern::parse(pattern).expect(pattern);
            assert_eq!(parsed.matches(path), want, "{pattern} {path}");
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
