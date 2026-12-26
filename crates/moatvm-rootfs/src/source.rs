//! Getting manifests and blobs, from a registry or from an OCI layout on disk.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::Deserialize;
use ureq::Agent;
use ureq::http::{Response, StatusCode, header};
use ureq::tls::{RootCerts, TlsConfig};

use crate::error::Context;
use crate::manifest::{self, Descriptor, MAX_MANIFEST, Manifest};
use crate::{Digest, Error, Reference, Result};

/// How long a registry may send nothing. Short in tests, which wait for it.
const IDLE_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });

/// Where the blobs of one image are.
pub enum Source {
    Registry(Registry),
    Layout(PathBuf),
}

impl Source {
    /// The source for `reference` and the digest it names, if that is known without asking.
    pub fn new(reference: &Reference) -> Result<Self> {
        Ok(match reference {
            Reference::Registry {
                registry,
                repository,
                tag,
                digest,
            } => Source::Registry(Registry::new(
                registry,
                repository,
                digest.as_ref().map_or_else(|| tag.clone(), Digest::to_string),
            )),
            Reference::Layout(path) => Source::Layout(path.clone()),
        })
    }

    /// The manifest the reference points to, and its digest.
    pub fn top(&self) -> Result<(Digest, Manifest)> {
        let bytes = match self {
            Source::Registry(r) => r.manifest(&r.wanted)?,
            // The index.json of a layout is itself an index of what is in it.
            Source::Layout(dir) => {
                let path = dir.join("index.json");
                if !path.exists() {
                    return Err(Error::Image(format!(
                        "{0} is not an image as Docker and Podman write it (there is no {1}). To build one:\n\
                         docker buildx build --output type=oci,tar=false,dest=DIRECTORY .\n\
                         podman build -t NAME . && podman save --format oci-dir -o DIRECTORY NAME",
                        dir.display(),
                        path.display()
                    )));
                }
                let file = File::open(&path).context(|| format!("open {}", path.display()))?;
                read_bounded(file, MAX_MANIFEST).context(|| format!("read {}", path.display()))?
            }
        };
        let digest = Digest::of(&bytes);
        if let Source::Registry(Registry { wanted, .. }) = self
            && wanted.starts_with("sha256:")
            && *wanted != digest.to_string()
        {
            return Err(Error::Registry(format!("asked for manifest {wanted}, got {digest}")));
        }
        Ok((digest, Manifest::parse(&bytes)?))
    }

    /// The configuration and the layers of the image for this machine, starting from the top manifest.
    pub fn image(&self, mut top: Manifest) -> Result<(Descriptor, Vec<Descriptor>)> {
        // An index can point to another one (a layout to a multi-platform image), but not endlessly.
        for _ in 0..4 {
            let entry = match &top {
                Manifest::Image { .. } => break,
                Manifest::Index(entries) => manifest::select(entries)?,
            };
            let bytes = match self {
                Source::Registry(r) => r.manifest(&entry.digest.to_string())?,
                Source::Layout(_) => self.small_blob(entry, MAX_MANIFEST)?,
            };
            if Digest::of(&bytes) != entry.digest {
                return Err(Error::Image(format!("manifest {} has another digest", entry.digest)));
            }
            top = Manifest::parse(&bytes)?;
        }
        match top {
            Manifest::Image { config, layers } => Ok((config, layers)),
            Manifest::Index(_) => Err(Error::Image("indexes are nested too deep".to_owned())),
        }
    }

    /// A blob that is small enough for memory.
    pub fn small_blob(&self, blob: &Descriptor, max: u64) -> Result<Vec<u8>> {
        if blob.size > max {
            return Err(Error::Image(format!(
                "{} is too large ({} bytes)",
                blob.digest, blob.size
            )));
        }
        let mut bytes = Vec::new();
        self.copy_blob(blob, &mut bytes)?;
        Ok(bytes)
    }

    /// Writes a blob to `out` and checks its size and its digest. After an error `out` holds garbage.
    pub fn copy_blob(&self, blob: &Descriptor, out: &mut dyn Write) -> Result<()> {
        let what = || format!("fetch {}", blob.digest);
        let reader: Box<dyn Read> = match self {
            Source::Registry(r) => r.blob(&blob.digest)?,
            Source::Layout(dir) => {
                let path = dir.join("blobs/sha256").join(blob.digest.hex());
                Box::new(File::open(&path).context(|| format!("open {}", path.display()))?)
            }
        };
        // One byte more than announced is enough to notice that there is more.
        let tee = Tee(reader.take(blob.size.saturating_add(1)), out);
        let (digest, size) = Digest::of_reader(tee).context(what)?;
        if size != blob.size {
            return Err(Error::Image(format!(
                "{} does not have the size the manifest gives ({} bytes)",
                blob.digest, blob.size
            )));
        }
        if digest != blob.digest {
            return Err(Error::Image(format!("{} has the digest {digest}", blob.digest)));
        }
        Ok(())
    }
}

/// Writes everything that is read from the first to the second.
struct Tee<'a, R>(R, &'a mut dyn Write);

impl<R: Read> Read for Tee<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.write_all(&buf[..n])?;
        Ok(n)
    }
}

fn read_bounded(reader: impl Read, max: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(bytes)
}

/// One repository in a registry that speaks the OCI distribution protocol, used without credentials.
pub struct Registry {
    agent: Agent,
    /// `https://host/v2/repository`
    base: String,
    /// The tag or digest the reference asks for.
    wanted: String,
    /// The anonymous token the registry asked us to get.
    token: Mutex<Option<String>>,
}

impl Registry {
    fn new(registry: &str, repository: &str, wanted: String) -> Self {
        let host = if registry == "docker.io" {
            "registry-1.docker.io"
        } else {
            registry
        };
        // Like Docker: only a registry on this machine may do without TLS.
        let local = matches!(host.split(':').next(), Some("localhost" | "127.0.0.1"));
        let scheme = if local { "http" } else { "https" };
        let tls = TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build();
        let agent = Agent::config_builder()
            .tls_config(tls)
            .https_only(!local)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(20)))
            // A server that stops in the middle; a slow one may take as long as it needs.
            .timeout_per_read(Some(IDLE_TIMEOUT))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .user_agent(concat!("moat/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Self {
            agent,
            base: format!("{scheme}://{host}/v2/{repository}"),
            wanted,
            token: Mutex::new(None),
        }
    }

    fn manifest(&self, reference: &str) -> Result<Vec<u8>> {
        let url = format!("{}/manifests/{reference}", self.base);
        let response = self.get(&url, Some(manifest::ACCEPT))?;
        read_bounded(response.into_body().into_reader(), MAX_MANIFEST).context(|| format!("read {url}"))
    }

    fn blob(&self, digest: &Digest) -> Result<Box<dyn Read>> {
        let response = self.get(&format!("{}/blobs/{digest}", self.base), None)?;
        // The caller bounds what it reads by the size in the manifest.
        let reader = response.into_body().into_with_config().limit(u64::MAX).reader();
        Ok(Box::new(reader))
    }

    /// A request, repeated with a token if the registry wants one.
    fn get(&self, url: &str, accept: Option<&str>) -> Result<Response<ureq::Body>> {
        let failed = |e: ureq::Error| Error::Registry(format!("{url}: {e}"));
        let mut token = self.token.lock().map_or(None, |t| t.clone());
        let mut renewed = false;
        loop {
            let mut request = self.agent.get(url);
            if let Some(accept) = accept {
                request = request.header(header::ACCEPT, accept);
            }
            if let Some(token) = &token {
                request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
            }
            let response = request.call().map_err(failed)?;
            match response.status() {
                StatusCode::OK => return Ok(response),
                StatusCode::UNAUTHORIZED if !renewed => {
                    let fresh = self.fetch_token(&response)?;
                    if let Ok(mut shared) = self.token.lock() {
                        *shared = Some(fresh.clone());
                    }
                    token = Some(fresh);
                    renewed = true;
                }
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => {
                    return Err(Error::Registry(format!(
                        "{url}: the image does not exist or is private ({})",
                        response.status()
                    )));
                }
                status => return Err(Error::Registry(format!("{url}: {status}"))),
            }
        }
    }

    /// Gets an anonymous token from where the registry's answer says.
    fn fetch_token(&self, response: &Response<ureq::Body>) -> Result<String> {
        #[derive(Deserialize)]
        struct Answer {
            token: Option<String>,
            access_token: Option<String>,
        }
        let refused = |why: &str| Error::Registry(format!("{}: {why}", self.base));
        let challenge = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .and_then(Challenge::parse)
            .ok_or_else(|| refused("asks for a kind of sign-in that is not supported"))?;
        let mut request = self.agent.get(&challenge.realm);
        for (key, value) in [("service", &challenge.service), ("scope", &challenge.scope)] {
            if let Some(value) = value {
                request = request.query(key, value);
            }
        }
        let response = request
            .call()
            .map_err(|e| Error::Registry(format!("{}: {e}", challenge.realm)))?;
        if response.status() != StatusCode::OK {
            return Err(refused(&format!("no anonymous access ({})", response.status())));
        }
        let bytes = read_bounded(response.into_body().into_reader(), 1 << 20).context(|| "read token".to_owned())?;
        let answer: Answer = serde_json::from_slice(&bytes).map_err(|_| refused("the token answer is not valid"))?;
        answer
            .token
            .or(answer.access_token)
            .ok_or_else(|| refused("the token answer holds no token"))
    }
}

/// `WWW-Authenticate: Bearer realm="…",service="…",scope="…"`
#[derive(Debug, PartialEq, Eq)]
struct Challenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

impl Challenge {
    fn parse(header: &str) -> Option<Self> {
        let (scheme, mut rest) = header.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return None;
        }
        let (mut realm, mut service, mut scope) = (None, None, None);
        while !rest.trim_start_matches([',', ' ']).is_empty() {
            let (key, after) = rest.trim_start_matches([',', ' ']).split_once('=')?;
            // Values can contain commas ("repository:x:pull,push"), so the quotes count.
            let value;
            (value, rest) = match after.strip_prefix('"') {
                Some(quoted) => quoted.split_once('"')?,
                None => after.split_once(',').unwrap_or((after, "")),
            };
            match key {
                "realm" => realm = Some(value.to_owned()),
                "service" => service = Some(value.to_owned()),
                "scope" => scope = Some(value.to_owned()),
                _ => {}
            }
        }
        Some(Self {
            realm: realm?,
            service,
            scope,
        })
    }
}

/// Downloads `blobs` into `dir`, some at a time, and returns their files in the same order.
pub fn download(source: &Source, blobs: &[Descriptor], dir: &Path) -> Result<Vec<PathBuf>> {
    const AT_ONCE: usize = 4;
    let next = Mutex::new(0..blobs.len());
    let work = || -> Result<()> {
        loop {
            let i = next.lock().map_or(None, |mut next| next.next());
            let Some(i) = i else { return Ok(()) };
            let path = blob_path(dir, i);
            let mut file = File::create_new(&path).context(|| format!("create {}", path.display()))?;
            if let Err(e) = source.copy_blob(&blobs[i], &mut file) {
                // Nobody needs the rest any more.
                if let Ok(mut next) = next.lock() {
                    *next = 0..0;
                }
                return Err(e);
            }
        }
    };
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..AT_ONCE).map(|_| s.spawn(work)).collect();
        workers.into_iter().try_for_each(|w| {
            w.join()
                .unwrap_or_else(|_| Err(Error::Registry("a download thread panicked".to_owned())))
        })
    })?;
    Ok((0..blobs.len()).map(|i| blob_path(dir, i)).collect())
}

fn blob_path(dir: &Path, i: usize) -> PathBuf {
    dir.join(format!("{i:03}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge() {
        let docker = r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:a/b:pull,push""#;
        assert_eq!(
            Challenge::parse(docker),
            Some(Challenge {
                realm: "https://auth.docker.io/token".to_owned(),
                service: Some("registry.docker.io".to_owned()),
                scope: Some("repository:a/b:pull,push".to_owned()),
            })
        );
        assert_eq!(
            Challenge::parse("bearer realm=https://x/token, error=\"none\""),
            Some(Challenge {
                realm: "https://x/token".to_owned(),
                service: None,
                scope: None,
            })
        );
        for bad in [
            "",
            "Bearer",
            "Basic realm=\"x\"",
            "Bearer service=\"x\"",
            "Bearer realm=\"x",
            "Bearer x",
        ] {
            assert_eq!(Challenge::parse(bad), None, "{bad:?}");
        }
    }
}
