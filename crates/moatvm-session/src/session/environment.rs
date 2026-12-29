//! What every program in the VM is told about the way out: the certificate authority of the session, and the proxy.

use std::collections::BTreeMap;

use moatvm_vm::HOST_ADDRESS;

/// Where Debian and Alpine keep the certificate authorities, and what we tell every tool to use.
pub(crate) const CA_FILE: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Where a system keeps certificate authorities of its own. When a package makes `update-ca-certificates` write
/// [`CA_FILE`] anew, ours is still in it.
pub(crate) const OWN_CA_FILE: &str = "/usr/local/share/ca-certificates/moat.crt";
/// Java has a list of its own, which no variable replaces without a message from every program. The places are those of
/// Debian's and Alpine's packages and of the usual images; more than one can be the same file. A Java that does not
/// take the certificate cannot connect, and that is no reason to stop the session. Arguments: the certificate, and the
/// root directory, which is empty in the guest.
///
/// A Java that a package brings during the session makes its list from the links in `/etc/ssl/certs`, so ours gets one,
/// as `update-ca-certificates` would make it.
pub(crate) const TRUST_IN_JAVA: &str = r#"
ln -sf "$1" "$2/etc/ssl/certs/moat.pem"
for store in "$JAVA_HOME"/lib/security/cacerts "$JAVA_HOME"/jre/lib/security/cacerts \
    "$2"/usr/lib/jvm/*/lib/security/cacerts "$2"/usr/lib/jvm/*/jre/lib/security/cacerts \
    "$2"/opt/*/lib/security/cacerts "$2"/opt/*/*/lib/security/cacerts; do
    [ -f "$store" ] || continue
    "${store%/lib/security/cacerts}/bin/keytool" -importcert -noprompt -alias moat -file "$1" -keystore "$store" \
        -storepass changeit </dev/null >/dev/null 2>&1 || :
done"#;
/// The variables with which tools are told so.
const CA_VARIABLES: [&str; 8] = [
    "CARGO_HTTP_CAINFO",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "NODE_EXTRA_CA_CERTS",
    "PIP_CERT",
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_FILE",
    "UV_SSL_CERT_FILE",
];

/// The agent's environment: the image's, then ours, then the agent's own.
pub(crate) fn environment(image: &[String], agent: BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env: BTreeMap<_, _> = image
        .iter()
        .filter_map(|entry| entry.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    let mut set = |name: &str, value: &str| env.insert(name.to_owned(), value.to_owned());
    for name in CA_VARIABLES {
        set(name, CA_FILE);
    }
    // Connections end at the proxy without this as well. But a tool that knows about it gets told why a host is denied,
    // instead of an unknown name.
    let proxy = format!("http://{HOST_ADDRESS}:3128");
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        set(name, &proxy);
    }
    for name in ["NO_PROXY", "no_proxy"] {
        set(name, "localhost,127.0.0.1,::1");
    }
    env.extend(agent);
    env
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::*;

    #[test]
    fn the_environment_of_the_agent() {
        let image = ["PATH=/opt/bin", "LANG=C.UTF-8", "SSL_CERT_FILE=/other", "broken"].map(str::to_owned);
        let agent = [("LANG".to_owned(), "de".to_owned())].into();
        let env = environment(&image, agent);
        for (name, value) in [
            ("PATH", "/opt/bin"),
            ("LANG", "de"),
            ("SSL_CERT_FILE", CA_FILE),
            ("https_proxy", "http://198.18.0.1:3128"),
        ] {
            assert_eq!(env[name], value);
        }
        assert!(!env.contains_key("broken"));
    }

    /// Every Java gets the certificate, and one that refuses it does not keep the others from it.
    #[test]
    fn java_is_told_about_the_certificate() {
        let dir = std::env::temp_dir().join(format!("moat-java-{}", std::process::id()));
        fs::create_dir_all(dir.join("etc/ssl/certs")).expect("create");
        let homes = ["home", "usr/lib/jvm/8/jre", "usr/lib/jvm/21", "opt/java/openjdk"].map(|home| dir.join(home));
        for home in &homes {
            fs::create_dir_all(home.join("lib/security")).expect("create");
            fs::create_dir_all(home.join("bin")).expect("create");
            fs::write(home.join("lib/security/cacerts"), "").expect("write");
            let keytool = home.join("bin/keytool");
            fs::write(&keytool, "#!/bin/sh\necho \"$@\" >\"$0.args\"; exit 1\n").expect("write");
            fs::set_permissions(&keytool, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let status = std::process::Command::new("sh")
            .args(["-c", TRUST_IN_JAVA, "moat", "/the/certificate"])
            .arg(&dir)
            .env("JAVA_HOME", &homes[0])
            .status()
            .expect("sh");
        assert!(status.success());
        let link = fs::read_link(dir.join("etc/ssl/certs/moat.pem")).expect("a link");
        assert_eq!(link, Path::new("/the/certificate"));
        for home in &homes {
            let args = fs::read_to_string(home.join("bin/keytool.args")).expect("keytool was called");
            let store = home.join("lib/security/cacerts");
            let want = format!("-file /the/certificate -keystore {}", store.display());
            assert!(args.contains(&want), "{args}");
        }
        fs::remove_dir_all(&dir).expect("remove");
    }
}
