//! The JSON documents of the OCI image spec, and Docker's older versions of them, as far as Moat needs them.

use serde::{Deserialize, Deserializer, Serialize};

use crate::{Digest, Error, Result};

/// Manifests larger than this are refused, as registries do.
pub const MAX_MANIFEST: u64 = 4 << 20;
/// Image configurations larger than this are refused.
pub const MAX_CONFIG: u64 = 8 << 20;
/// No image has more layers than this (Docker's limit is 127).
const MAX_LAYERS: usize = 512;

/// The media types a manifest request accepts.
pub const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.oci.image.manifest.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json";

/// A pointer to a blob.
#[derive(Clone, Debug, Deserialize)]
pub struct Descriptor {
    pub digest: Digest,
    pub size: u64,
    platform: Option<Platform>,
}

#[derive(Clone, Debug, Deserialize)]
struct Platform {
    os: String,
    architecture: String,
}

/// An image manifest, or the index of a multi-platform image.
#[derive(Debug)]
pub enum Manifest {
    Image {
        config: Descriptor,
        layers: Vec<Descriptor>,
    },
    Index(Vec<Descriptor>),
}

impl Manifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        // The two are told apart by what they contain: the media type is optional in OCI documents.
        #[derive(Deserialize)]
        struct Raw {
            config: Option<Descriptor>,
            layers: Option<Vec<Descriptor>>,
            manifests: Option<Vec<Descriptor>>,
        }
        let raw: Raw = serde_json::from_slice(bytes).map_err(|e| Error::Image(format!("manifest: {e}")))?;
        match raw {
            Raw {
                config: Some(config),
                layers: Some(layers),
                manifests: None,
            } => {
                if layers.len() > MAX_LAYERS {
                    return Err(Error::Image(format!("{} layers are too many", layers.len())));
                }
                Ok(Manifest::Image { config, layers })
            }
            Raw {
                config: None,
                layers: None,
                manifests: Some(manifests),
            } => Ok(Manifest::Index(manifests)),
            _ => Err(Error::Image(
                "the manifest is neither an image nor an index of images".to_owned(),
            )),
        }
    }
}

/// What a microVM on this machine can run, in the words of OCI: the guest has the same processor as the host.
pub const ARCHITECTURE: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "amd64"
};

/// The entry of an index that a microVM can run: Linux on [`ARCHITECTURE`], or the only one if none names a platform.
pub fn select(entries: &[Descriptor]) -> Result<&Descriptor> {
    let matching = entries.iter().find(|d| {
        d.platform
            .as_ref()
            .is_some_and(|p| p.os == "linux" && p.architecture == ARCHITECTURE)
    });
    match (matching, entries) {
        (Some(d), _) => Ok(d),
        (None, [only]) if only.platform.is_none() => Ok(only),
        _ => Err(Error::Image(format!("there is no image for linux/{ARCHITECTURE}"))),
    }
}

/// How the image wants to be run, from its configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RunConfig {
    /// The start of the command line.
    #[serde(deserialize_with = "null_as_default")]
    pub entrypoint: Vec<String>,
    /// The rest of the command line, which a caller may replace.
    #[serde(deserialize_with = "null_as_default")]
    pub cmd: Vec<String>,
    /// The environment as `KEY=value`.
    #[serde(deserialize_with = "null_as_default")]
    pub env: Vec<String>,
    /// The working directory; empty means `/`.
    pub working_dir: String,
    /// The user as written in the image: a name or a uid, with an optional `:group`. Empty means root.
    pub user: String,
}

impl RunConfig {
    /// The value of a variable in the environment. If it is there twice, the last one counts.
    pub fn variable(&self, name: &str) -> Option<&str> {
        let mut entries = self.env.iter().rev().filter_map(|entry| entry.split_once('='));
        entries.find_map(|(key, value)| (key == name).then_some(value))
    }
}

/// Reads the image configuration.
pub fn parse_config(bytes: &[u8]) -> Result<RunConfig> {
    #[derive(Deserialize)]
    struct Raw {
        os: String,
        architecture: String,
        #[serde(default, deserialize_with = "null_as_default")]
        config: Inner,
    }
    #[derive(Default, Deserialize)]
    #[serde(default, rename_all = "PascalCase")]
    struct Inner {
        #[serde(deserialize_with = "null_as_default")]
        entrypoint: Vec<String>,
        #[serde(deserialize_with = "null_as_default")]
        cmd: Vec<String>,
        #[serde(deserialize_with = "null_as_default")]
        env: Vec<String>,
        #[serde(deserialize_with = "null_as_default")]
        working_dir: String,
        #[serde(deserialize_with = "null_as_default")]
        user: String,
    }
    let raw: Raw = serde_json::from_slice(bytes).map_err(|e| Error::Image(format!("configuration: {e}")))?;
    if raw.os != "linux" || raw.architecture != ARCHITECTURE {
        return Err(Error::Image(format!(
            "it is for {}/{}, but microVMs on this machine run linux/{ARCHITECTURE}",
            raw.os, raw.architecture
        )));
    }
    Ok(RunConfig {
        entrypoint: raw.config.entrypoint,
        cmd: raw.config.cmd,
        env: raw.config.env,
        working_dir: raw.config.working_dir,
        user: raw.config.user,
    })
}

/// Go programs write an empty list as `null`.
fn null_as_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(d: D) -> std::result::Result<T, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A processor that this machine does not have.
    const OTHER: &str = if cfg!(target_arch = "aarch64") {
        "amd64"
    } else {
        "arm64"
    };

    fn descriptor(platform: Option<(&str, &str)>) -> String {
        let platform = platform.map_or(String::new(), |(os, arch)| {
            format!(r#","platform":{{"os":"{os}","architecture":"{arch}"}}"#)
        });
        format!(
            r#"{{"digest":"{}","size":1{platform}}}"#,
            Digest::of(platform.as_bytes())
        )
    }

    #[test]
    fn select_platform() {
        let other = descriptor(Some(("linux", OTHER)));
        let ours = descriptor(Some(("linux", ARCHITECTURE)));
        let windows = descriptor(Some(("windows", ARCHITECTURE)));
        let none = descriptor(None);
        let cases = [
            (vec![&other, &ours], Some(1)),
            (vec![&windows, &other], None),
            (vec![&none], Some(0)),
            (vec![&other], None),
            (vec![&none, &none], None),
            (vec![], None),
        ];
        for (entries, want) in cases {
            let list = entries.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",");
            let Manifest::Index(entries) =
                Manifest::parse(format!(r#"{{"manifests":[{list}]}}"#).as_bytes()).expect("index")
            else {
                panic!("not an index");
            };
            let got = select(&entries).ok().map(|d| d.digest.clone());
            assert_eq!(got, want.map(|i: usize| entries[i].digest.clone()), "{list}");
        }
    }

    #[test]
    fn config() {
        let got = parse_config(
            format!(
                r#"{{"os":"linux","architecture":"{ARCHITECTURE}","config":{{"Entrypoint":null,"Cmd":["sh"],"Env":["A=b"],
                "WorkingDir":"/work","User":"1000","Labels":{{"x":"y"}}}},"rootfs":{{}}}}"#
            )
            .as_bytes(),
        )
        .expect("valid");
        let want = RunConfig {
            entrypoint: vec![],
            cmd: vec!["sh".to_owned()],
            env: vec!["A=b".to_owned()],
            working_dir: "/work".to_owned(),
            user: "1000".to_owned(),
        };
        assert_eq!(got, want);
        assert_eq!(
            parse_config(format!(r#"{{"os":"linux","architecture":"{ARCHITECTURE}"}}"#).as_bytes()).expect("valid"),
            RunConfig::default()
        );
    }

    #[test]
    fn refused() {
        for bad in [
            "",
            "[]",
            "{}",
            r#"{"manifests":[],"layers":[]}"#,
            r#"{"manifests":[{"digest":"x","size":1}]}"#,
        ] {
            assert!(Manifest::parse(bad.as_bytes()).is_err(), "{bad:?} must not parse");
        }
        assert!(parse_config(format!(r#"{{"os":"linux","architecture":"{OTHER}"}}"#).as_bytes()).is_err());
    }
}
