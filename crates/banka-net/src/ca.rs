use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use banka_os::{FileLock, OpenOptionsExt};
use lru::LruCache;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData, SerialNumber,
};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroizing;

pub const CERT_FILE: &str = "ca.pem";
pub const KEY_FILE: &str = "ca.key";
const LOCK_FILE: &str = ".lock";

const DAY: Duration = Duration::from_secs(24 * 3600);
const BACKDATE: Duration = Duration::from_secs(2 * 24 * 3600);
const CA_LIFETIME: Duration = Duration::from_secs(10 * 365 * 24 * 3600);
const CA_MIN_LEFT: Duration = Duration::from_secs(120 * 24 * 3600);
const LEAF_LIFETIME: Duration = Duration::from_secs(90 * 24 * 3600);
const MAX_LEAVES: NonZeroUsize = NonZeroUsize::new(256).unwrap();

#[derive(Debug, thiserror::Error)]
pub enum CaError {
    #[error("{path}: {source}")]
    File { path: PathBuf, source: io::Error },
    #[error("certificate error: {0}")]
    Certificate(#[from] rcgen::Error),
    #[error("TLS configuration error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("the CA certificate and key do not belong together")]
    Mismatch,
    #[error("invalid PEM data")]
    Pem,
    #[error("no random numbers available")]
    Random,
}

type Leaves = LruCache<String, (Arc<ServerConfig>, SystemTime)>;

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert: CertificateDer<'static>,
    cert_pem: String,
    not_after: SystemTime,
    leaf_key: KeyPair,
    leaves: Mutex<Leaves>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca").field("not_after", &self.not_after).finish_non_exhaustive()
    }
}

impl Ca {
    pub fn load_or_create(dir: &Path) -> Result<Self, CaError> {
        let fail = |path: &Path| {
            let path = path.to_owned();
            move |source| CaError::File { path, source }
        };
        banka_os::create_private_dir(dir).map_err(fail(dir))?;
        let lock_path = dir.join(LOCK_FILE);
        let lock = FileLock::acquire(&lock_path, true).map_err(fail(&lock_path))?;

        let (cert_path, key_path) = (dir.join(CERT_FILE), dir.join(KEY_FILE));
        let cert = read(&cert_path).map_err(fail(&cert_path))?;
        let key = read(&key_path).map_err(fail(&key_path))?;
        if let (Some(cert), Some(key)) = (cert, key) {
            match Self::from_pem(&cert, &key) {
                Ok(ca) if ca.not_after > SystemTime::now() + CA_MIN_LEFT => return Ok(ca),
                Ok(_) => tracing::warn!("the sandbox CA is about to expire, creating a new one"),
                Err(CaError::Mismatch) => {
                    tracing::warn!("inconsistent sandbox CA, creating a new one")
                }
                Err(e) => return Err(e),
            }
        }
        let (cert, key) = Self::generate_pem()?;
        write_atomically(&key_path, key.as_bytes(), true).map_err(fail(&key_path))?;
        write_atomically(&cert_path, cert.as_bytes(), false).map_err(fail(&cert_path))?;
        drop(lock);
        Self::from_pem(&cert, &key)
    }

    pub fn ephemeral() -> Result<Self, CaError> {
        let (cert, key) = Self::generate_pem()?;
        Self::from_pem(&cert, &key)
    }

    pub fn generate_pem() -> Result<(String, Zeroizing<String>), CaError> {
        let key = KeyPair::generate()?;
        let mut p = CertificateParams::default();
        let now = SystemTime::now();
        p.not_before = (now - BACKDATE).into();
        p.not_after = (now + CA_LIFETIME).into();
        p.serial_number = Some(random_serial()?);
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.distinguished_name = Default::default();
        p.distinguished_name.push(DnType::OrganizationName, "banka");
        let id = getrandom::u32().map_err(|_| CaError::Random)?;
        p.distinguished_name.push(DnType::CommonName, format!("banka sandbox CA {id:08x}"));
        let cert = p.self_signed(&key)?;
        Ok((cert.pem(), Zeroizing::new(key.serialize_pem())))
    }

    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, CaError> {
        let key = KeyPair::from_pem(key_pem)?;
        let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|_| CaError::Pem)?;
        let (_, x509) = x509_parser::parse_x509_certificate(&cert).map_err(|_| CaError::Pem)?;
        if x509.public_key().subject_public_key.data.as_ref() != key.der_bytes() {
            return Err(CaError::Mismatch);
        }
        let expires = u64::try_from(x509.validity().not_after.timestamp()).unwrap_or(0);
        let not_after = SystemTime::UNIX_EPOCH + Duration::from_secs(expires);
        let issuer = Issuer::from_ca_cert_der(&cert, key)?;
        Ok(Self {
            issuer,
            cert_pem: cert_pem.to_owned(),
            cert: cert.into_owned(),
            not_after,
            leaf_key: KeyPair::generate()?,
            leaves: Mutex::new(LruCache::new(MAX_LEAVES)),
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert
    }

    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, CaError> {
        let now = SystemTime::now();
        let mut leaves = self.leaves.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((config, renew_at)) = leaves.get(host)
            && now < *renew_at
        {
            return Ok(config.clone());
        }
        let config = Arc::new(self.mint(host, now)?);
        leaves.put(host.to_owned(), (config.clone(), now + LEAF_LIFETIME / 2));
        Ok(config)
    }

    fn mint(&self, host: &str, now: SystemTime) -> Result<ServerConfig, CaError> {
        let mut p = CertificateParams::new([host.to_owned()])?;
        p.not_before = (now - BACKDATE).into();
        p.not_after = (now + LEAF_LIFETIME).min(self.not_after - DAY).into();
        p.serial_number = Some(random_serial()?);
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // Required by strict verifiers such as Python 3.13.
        p.use_authority_key_identifier_extension = true;
        p.distinguished_name = Default::default();
        // Common names are limited to 64 characters; clients only look at the SAN anyway.
        p.distinguished_name.push(DnType::CommonName, if host.len() <= 64 { host } else { "banka sandbox" });
        let leaf = p.signed_by(&self.leaf_key, &self.issuer)?;
        let key = PrivateKeyDer::Pkcs8(self.leaf_key.serialize_der().into());
        let mut config = ServerConfig::builder_with_provider(crate::crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone(), self.cert.clone()], key)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

fn random_serial() -> Result<SerialNumber, CaError> {
    let mut serial = [0; 16];
    getrandom::fill(&mut serial).map_err(|_| CaError::Random)?;
    serial[0] = serial[0] & 0x7f | 0x40; // positive and of constant length
    Ok(SerialNumber::from_slice(&serial))
}

fn read(path: &Path) -> io::Result<Option<Zeroizing<String>>> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut text = Zeroizing::new(String::new());
    file.read_to_string(&mut text)?;
    Ok(Some(text))
}

fn write_atomically(path: &Path, data: &[u8], private: bool) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut open = OpenOptions::new();
    if private {
        open.private();
    }
    let mut file = open.write(true).create_new(true).open(&tmp)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    path.parent().map_or(Ok(()), banka_os::sync_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_with_tight_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a/ca");
        let first = Ca::load_or_create(&dir).unwrap();
        let second = Ca::load_or_create(&dir).unwrap();
        assert_eq!(first.cert_pem(), second.cert_pem());
        banka_os::check_private_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(dir.join(KEY_FILE)), mode(dir.clone())), (0o600, 0o700));
        }
        let (_, other_key) = Ca::generate_pem().unwrap();
        fs::write(dir.join(KEY_FILE), other_key.as_bytes()).unwrap();
        let third = Ca::load_or_create(&dir).unwrap();
        assert_ne!(first.cert_pem(), third.cert_pem());
        fs::write(dir.join(CERT_FILE), "garbage").unwrap();
        assert!(Ca::load_or_create(&dir).is_err());
    }

    #[test]
    fn concurrent_creation_yields_one_ca() {
        let tmp = tempfile::tempdir().unwrap();
        let certs: Vec<String> = std::thread::scope(|s| {
            let threads: Vec<_> = (0..8)
                .map(|_| s.spawn(|| Ca::load_or_create(tmp.path()).unwrap().cert_pem().to_owned()))
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(certs.windows(2).all(|w| w[0] == w[1]));
    }

    #[test]
    fn leaves_are_cached_and_accepted() {
        let ca = Ca::ephemeral().unwrap();
        let a = ca.server_config("api.example.com").unwrap();
        assert!(Arc::ptr_eq(&a, &ca.server_config("api.example.com").unwrap()));
        ca.server_config(&format!("{}.example.com", "x".repeat(63))).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert_der().clone()).unwrap();
        for (name, ok) in [("api.example.com", true), ("www.example.com", false)] {
            let client = rustls::ClientConfig::builder_with_provider(crate::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            let mut c = rustls::ClientConnection::new(client.into(), name.try_into().unwrap()).unwrap();
            let mut s = rustls::ServerConnection::new(a.clone()).unwrap();
            let mut result = Ok(());
            while result.is_ok() && (c.is_handshaking() || s.is_handshaking()) {
                let mut buf = Vec::new();
                c.write_tls(&mut buf).unwrap();
                s.read_tls(&mut buf.as_slice()).unwrap();
                s.process_new_packets().unwrap();
                buf.clear();
                s.write_tls(&mut buf).unwrap();
                c.read_tls(&mut buf.as_slice()).unwrap();
                result = c.process_new_packets().map(|_| ());
            }
            assert_eq!(result.is_ok(), ok, "{name}: {result:?}");
        }
    }
}
