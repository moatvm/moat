use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use crate::{Digest, Error};

/// Where an image comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reference {
    /// An image in a registry, such as `debian:13` or `ghcr.io/owner/image@sha256:…`.
    Registry {
        /// Host, and port if there is one: `docker.io`, `localhost:5000`.
        registry: String,
        /// The image's name in the registry: `library/debian`.
        repository: String,
        /// The tag. It is ignored when there is a digest.
        tag: String,
        /// The digest the reference pins.
        digest: Option<Digest>,
    },
    /// An OCI layout, a directory on this machine: `oci:/path/to/layout`, or only the path if it begins with `/` or `.`.
    Layout(PathBuf),
}

impl FromStr for Reference {
    type Err = Error;

    /// Parses a reference the way Docker does: no registry means Docker Hub, no tag means `latest`.
    fn from_str(s: &str) -> Result<Self, Error> {
        let bad = |why: &str| Err(Error::Reference(format!("{s:?}: {why}")));
        if let Some(path) = s.strip_prefix("oci:") {
            return if path.is_empty() {
                bad("no path")
            } else {
                Ok(Reference::Layout(path.into()))
            };
        }
        // No name of an image begins like this.
        if s.starts_with(['/', '.']) {
            return Ok(Reference::Layout(s.into()));
        }
        let (name, digest) = match s.split_once('@') {
            Some((name, digest)) => match digest.parse() {
                Ok(digest) => (name, Some(digest)),
                Err(_) => return bad("the digest is not sha256:<64 hex digits>"),
            },
            None => (s, None),
        };
        // A colon after the last slash separates the tag; one before it belongs to the registry's port.
        let (name, tag) = match name.rsplit_once(':') {
            Some((name, tag)) if !tag.contains('/') => (name, tag),
            _ => (name, "latest"),
        };
        let (registry, repository) = match name.split_once('/') {
            // The images Docker itself maintains are below library/, also when the registry is named.
            Some(("docker.io", rest)) if !rest.contains('/') => ("docker.io", format!("library/{rest}")),
            Some((first, rest)) if first.contains(['.', ':']) || first == "localhost" => (first, rest.to_owned()),
            Some(_) => ("docker.io", name.to_owned()),
            None => ("docker.io", format!("library/{name}")),
        };
        let host_ok = registry
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
        if !host_ok {
            return bad("invalid registry");
        }
        // The parts go into URLs, so nothing but the characters of the distribution spec.
        let part_ok = |part: &str| {
            part.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                && part
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        };
        if !repository.split('/').all(part_ok) {
            return bad("invalid image name");
        }
        let tag_ok = !tag.is_empty()
            && tag.len() <= 128
            && !tag.starts_with(['.', '-'])
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !tag_ok {
            return bad("invalid tag");
        }
        Ok(Reference::Registry {
            registry: registry.to_owned(),
            repository,
            tag: tag.to_owned(),
            digest,
        })
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reference::Registry {
                registry,
                repository,
                tag,
                digest: None,
            } => write!(f, "{registry}/{repository}:{tag}"),
            Reference::Registry {
                registry,
                repository,
                digest: Some(digest),
                ..
            } => write!(f, "{registry}/{repository}@{digest}"),
            Reference::Layout(path) => write!(f, "oci:{}", path.display()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        let digest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let cases = [
            ("debian", "docker.io/library/debian:latest".to_owned()),
            ("debian:13", "docker.io/library/debian:13".to_owned()),
            ("docker.io/debian:13", "docker.io/library/debian:13".to_owned()),
            ("docker.io/library/debian", "docker.io/library/debian:latest".to_owned()),
            ("docker.io/alpine/socat", "docker.io/alpine/socat:latest".to_owned()),
            ("alpine/socat", "docker.io/alpine/socat:latest".to_owned()),
            ("ghcr.io/moatvm/base:1", "ghcr.io/moatvm/base:1".to_owned()),
            ("localhost:5000/a/b/c", "localhost:5000/a/b/c:latest".to_owned()),
            ("localhost/x:y", "localhost/x:y".to_owned()),
            ("oci:/tmp/layout", "oci:/tmp/layout".to_owned()),
            ("oci:layout", "oci:layout".to_owned()),
            ("/tmp/layout", "oci:/tmp/layout".to_owned()),
            ("./layout", "oci:./layout".to_owned()),
            ("..", "oci:..".to_owned()),
            (
                &format!("debian:13@{digest}"),
                format!("docker.io/library/debian@{digest}"),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(input.parse::<Reference>().expect(input).to_string(), want);
        }
    }

    #[test]
    fn parse_errors() {
        for bad in [
            "",
            "oci:",
            "Debian",
            "debian:",
            "debian:a b",
            "debian@sha256:123",
            "ghcr.io/../../v2/secret",
            "ghcr.io/a/../b",
            "ghcr.io/a//b",
            "ghcr.io/a?x=y",
            "evil.example#/a",
            "user@evil.example/a",
        ] {
            assert!(bad.parse::<Reference>().is_err(), "{bad:?} must not parse");
        }
    }
}
