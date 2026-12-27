//! Images for tests: Moat's own, as `make image` builds it, with programs of the test in it. No Docker is needed for that.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::common::{self, from_env, machine};

/// As images name it.
const ARCHITECTURE: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "amd64"
};

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// The image `base` with one more layer, which has these Bash scripts in `/usr/local/bin`. `name` is that of the directory
/// for it, and `user` who runs programs in it.
pub fn with_programs(name: &str, programs: &[(&str, &str)], user: &str) -> PathBuf {
    let from = from_env("MOAT_TEST_IMAGE");
    let to = machine().state.join(name);
    let sh = |script: &str, args: &[&Path]| {
        let status = common::command("sh").args(["-ec", script, "sh"]).args(args).status();
        assert!(status.expect("sh").success(), "{script}");
    };
    // A clone if the file system can do that. The tools of the two systems name the same things differently.
    let (copy, tar) = if cfg!(target_os = "macos") {
        (
            "-cR",
            "--format ustar --no-xattrs --uid 0 --gid 0 --uname root --gname root",
        )
    } else {
        ("-R --reflink=auto", "--format ustar --owner=root:0 --group=root:0")
    };
    sh(
        &format!(r#"mkdir -p "$(dirname "$2")"; rm -rf "$2"; cp {copy} "$1" "$2"; chmod -R u+w "$2""#),
        &[&from, &to],
    );
    sh(r#"mkdir -p "$1/layer/usr/local/bin""#, &[&to]);
    let mut names = Vec::new();
    for (name, script) in programs {
        let name = format!("usr/local/bin/{name}");
        let mut write = common::command("sh");
        write.args(["-ec", r#"printf '#!/bin/bash\n%s\n' "$2" >"$1"; chmod 755 "$1""#, "sh"]);
        let status = write.arg(to.join("layer").join(&name)).arg(script).status();
        assert!(status.expect("sh").success(), "{name}");
        names.push(name);
    }
    // Always the same bytes, so that the image is converted only once.
    sh(
        &format!(
            r#"cd "$1/layer"; TZ=UTC touch -t 200001010000 usr/local/bin/*; tar {tar} -cf ../layer.tar {}"#,
            names.join(" ")
        ),
        &[&to],
    );
    let blob = |digest: &Value| {
        let hex = digest.as_str().and_then(|digest| digest.strip_prefix("sha256:"));
        let bytes = fs::read(to.join("blobs/sha256").join(hex.expect("a digest"))).expect("a blob");
        serde_json::from_slice::<Value>(&bytes).expect("JSON")
    };
    let add = |bytes: &[u8]| {
        let digest = sha256(bytes);
        fs::write(to.join("blobs/sha256").join(&digest), bytes).expect("write a blob");
        (json!(format!("sha256:{digest}")), json!(bytes.len()))
    };
    let index: Value = serde_json::from_slice(&fs::read(to.join("index.json")).expect("the index")).expect("JSON");
    let mut manifest = blob(&index["manifests"][0]["digest"]);
    while manifest.get("manifests").is_some() {
        manifest = blob(&manifest["manifests"][0]["digest"]);
    }
    let mut config = blob(&manifest["config"]["digest"]);

    let (layer, size) = add(&fs::read(to.join("layer.tar")).expect("the layer"));
    config["config"]["User"] = json!(user);
    config["rootfs"]["diff_ids"]
        .as_array_mut()
        .expect("layers")
        .push(layer.clone());
    // It has one entry for each layer, and need not be there.
    config.as_object_mut().expect("an object").remove("history");
    let docker = manifest["config"]["mediaType"]
        .as_str()
        .is_some_and(|kind| kind.contains("docker"));
    let kind = if docker {
        "application/vnd.docker.image.rootfs.diff.tar"
    } else {
        "application/vnd.oci.image.layer.v1.tar"
    };
    let layers = manifest["layers"].as_array_mut().expect("layers");
    layers.push(json!({ "mediaType": kind, "digest": layer, "size": size }));
    let (digest, size) = add(&serde_json::to_vec(&config).expect("JSON"));
    (manifest["config"]["digest"], manifest["config"]["size"]) = (digest, size);
    let (digest, size) = add(&serde_json::to_vec(&manifest).expect("JSON"));
    let kind = manifest.get("mediaType").cloned();
    let index = json!({ "schemaVersion": 2, "manifests": [{
        "mediaType": kind.unwrap_or_else(|| json!("application/vnd.oci.image.manifest.v1+json")),
        "digest": digest, "size": size, "platform": { "os": "linux", "architecture": ARCHITECTURE },
    }]});
    fs::write(to.join("index.json"), index.to_string()).expect("write the index");
    to
}
