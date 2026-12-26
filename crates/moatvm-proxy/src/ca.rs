//! The certificate authority of a session.
//!
//! It exists only in memory and only as long as the session. Its certificate is in the trust store of the VM and
//! nowhere else, so nobody but the agent believes what it signs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use moatvm_policy::HostName;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::PrivateKeyDer;
use time::OffsetDateTime;

use crate::Error;

/// How long the certificates are valid. The key is gone long before, with the session.
const VALIDITY: Duration = Duration::from_secs(30 * 24 * 3600);
/// The clock of the VM may be a little behind.
const BACKDATE: Duration = Duration::from_secs(24 * 3600);
/// How many hosts are remembered. In `allow` mode the guest can come up with any number of them.
const MAX_CACHED: usize = 256;

pub struct SessionCa {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
    /// All hosts share one key: whoever could read it could read the CA's key as well.
    key: KeyPair,
    provider: Arc<CryptoProvider>,
    configs: Mutex<HashMap<HostName, Arc<ServerConfig>>>,
}

impl SessionCa {
    pub fn new(provider: Arc<CryptoProvider>) -> Result<Self, Error> {
        let mut params = params(Vec::new(), "Moat session CA")?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
        let ca_key = KeyPair::generate().map_err(Error::Certificate)?;
        let pem = params.self_signed(&ca_key).map_err(Error::Certificate)?.pem();
        Ok(Self {
            pem,
            issuer: Issuer::new(params, ca_key),
            key: KeyPair::generate().map_err(Error::Certificate)?,
            provider,
            configs: Mutex::default(),
        })
    }

    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// The TLS configuration with a certificate for `host`.
    pub fn server_config(&self, host: &HostName) -> Result<Arc<ServerConfig>, Error> {
        let mut configs = self.configs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(config) = configs.get(host) {
            return Ok(Arc::clone(config));
        }
        let config = Arc::new(self.issue(host)?);
        if configs.len() >= MAX_CACHED {
            configs.clear();
        }
        configs.insert(host.clone(), Arc::clone(&config));
        Ok(config)
    }

    fn issue(&self, host: &HostName) -> Result<ServerConfig, Error> {
        let mut params = params(vec![host.as_str().to_owned()], "Moat")?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        // Without one of its own, rcgen derives it from the key, which all hosts share. Clients such as Firefox do not
        // take two certificates of one issuer with the same number.
        let mut serial = [0; 16];
        self.provider
            .secure_random
            .fill(&mut serial)
            .map_err(|_| Error::Tls(rustls::Error::FailedToGetRandomBytes))?;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        let certificate = params.signed_by(&self.key, &self.issuer).map_err(Error::Certificate)?;
        let key = PrivateKeyDer::Pkcs8(self.key.serialize_der().into());
        let mut config = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .and_then(|builder| {
                builder
                    .with_no_client_auth()
                    .with_single_cert(vec![certificate.der().clone()], key)
            })
            .map_err(Error::Tls)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

fn params(names: Vec<String>, common_name: &str) -> Result<CertificateParams, Error> {
    let mut params = CertificateParams::new(names).map_err(Error::Certificate)?;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - BACKDATE;
    params.not_after = now + VALIDITY;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, common_name);
    Ok(params)
}
