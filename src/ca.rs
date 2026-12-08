//! Local certificate authority: a root CA kept in the config directory, and per-host leaf
//! certificates minted on the fly for HTTPS interception.

use anyhow::{Context as _, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    ca_der: CertificateDer<'static>,
    pub cert_pem: String,
    pub cert_path: PathBuf,
    /// One key for every leaf certificate (minting stays fast).
    leaf_key: KeyPair,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl Ca {
    pub fn load_or_create(dir: &Path) -> Result<Ca> {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        let cert_path = dir.join("proxykepler-ca.pem");
        let key_path = dir.join("proxykepler-ca.key");
        let (issuer, cert_pem) = if cert_path.exists() && key_path.exists() {
            let cert_pem = std::fs::read_to_string(&cert_path)?;
            let key = KeyPair::from_pem(&std::fs::read_to_string(&key_path)?).context("CA key")?;
            (Issuer::from_ca_cert_pem(&cert_pem, key).context("CA certificate")?, cert_pem)
        } else {
            let key = KeyPair::generate()?;
            let mut p = CertificateParams::default();
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let mut dn = DistinguishedName::new();
            let host = hostname();
            dn.push(DnType::CommonName, format!("proxykepler CA ({host})"));
            dn.push(DnType::OrganizationName, "proxykepler");
            p.distinguished_name = dn;
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
            let now = OffsetDateTime::now_utc();
            p.not_before = now - Duration::days(1);
            p.not_after = now + Duration::days(3650);
            let cert = p.self_signed(&key)?;
            let cert_pem = cert.pem();
            write_private(&key_path, key.serialize_pem().as_bytes())?;
            std::fs::write(&cert_path, &cert_pem)?;
            (Issuer::new(p, key), cert_pem)
        };
        let ca_der = rustls_pemfile_der(&cert_pem).context("CA PEM")?;
        Ok(Ca { issuer, ca_der, cert_pem, cert_path, leaf_key: KeyPair::generate()?, cache: Mutex::new(HashMap::new()) })
    }

    /// TLS server config presenting a certificate for `host`.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let host = host.to_ascii_lowercase();
        if let Some(c) = self.cache.lock().unwrap().get(&host) {
            return Ok(c.clone());
        }
        let mut p = CertificateParams::new(vec![host.clone()])?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host.clone());
        dn.push(DnType::OrganizationName, "proxykepler");
        p.distinguished_name = dn;
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
        p.use_authority_key_identifier_extension = true;
        let now = OffsetDateTime::now_utc();
        p.not_before = now - Duration::days(1);
        // Apple rejects TLS server certificates valid for more than 398 days.
        p.not_after = now + Duration::days(365);
        let cert = p.signed_by(&self.leaf_key, &self.issuer)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone(), self.ca_der.clone()], key)?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        let mut cache = self.cache.lock().unwrap();
        if cache.len() > 2000 {
            cache.clear();
        }
        cache.insert(host, cfg.clone());
        Ok(cfg)
    }
}

impl Ca {
    /// System CA bundle + this CA, for tools whose CA setting replaces the defaults
    /// (SSL_CERT_FILE, CURL_CA_BUNDLE, REQUESTS_CA_BUNDLE). Falls back to the CA alone.
    pub fn bundle_path(&self) -> PathBuf {
        let out = self.cert_path.with_file_name("proxykepler-bundle.pem");
        let system = [
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
        ]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok());
        let Some(mut bundle) = system else { return self.cert_path.clone() };
        if !bundle.ends_with('\n') {
            bundle.push('\n');
        }
        bundle.push_str(&self.cert_pem);
        if std::fs::read_to_string(&out).ok().as_deref() != Some(bundle.as_str()) && std::fs::write(&out, bundle).is_err() {
            return self.cert_path.clone();
        }
        out
    }
}

fn rustls_pemfile_der(pem: &str) -> Option<CertificateDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    CertificateDer::from_pem_slice(pem.as_bytes()).ok()
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(data)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)?;
        Ok(())
    }
}

pub fn hostname() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "local".into())
}
