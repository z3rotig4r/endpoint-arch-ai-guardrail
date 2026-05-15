//! SNI-driven TLS certificate authority.
//!
//! Generates a self-signed root CA at startup, then issues ECDSA P-256 leaf
//! certs on-demand per hostname.  Leaf certs are cached for 1 hour.
//!
//! Thread-safe — wrap in `Arc<CertAuthority>` and share across tasks.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    ServerConfig,
};

const LEAF_TTL: Duration = Duration::from_secs(3600);

// ─── Cached leaf entry ────────────────────────────────────────────────────────

struct Cached {
    key: Arc<CertifiedKey>,
    deadline: Instant,
}

// ─── CertAuthority ────────────────────────────────────────────────────────────

/// In-process root CA.  Issues and caches short-lived leaf certs per SNI host.
///
/// # 동시성
/// `cache`는 `RwLock<HashMap>`:
/// - 캐시 히트 → `read()` lock (다수 동시 접근 허용).
/// - 캐시 미스 → `write()` lock (키 생성 후 삽입 시만).
pub struct CertAuthority {
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
    cache: RwLock<HashMap<String, Cached>>,
}

// SAFETY: rcgen Certificate and KeyPair are Send.
unsafe impl Send for CertAuthority {}
unsafe impl Sync for CertAuthority {}

impl CertAuthority {
    /// Generate a self-signed root CA key pair + certificate.
    pub fn new() -> Result<Self> {
        let ca_key = KeyPair::generate().context("CA ECDSA key generation failed")?;

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Endpoint Guardrail CA");
        dn.push(DnType::OrganizationName, "Guardrail Internal");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let ca_cert = params
            .self_signed(&ca_key)
            .context("CA self-sign failed")?;

        tracing::info!("root CA generated (ECDSA P-256)");
        Ok(Self {
            ca_cert,
            ca_key,
            cache: RwLock::new(HashMap::new()),
        })
    }

    /// DER bytes of the root CA certificate (install into client trust stores).
    pub fn ca_cert_der(&self) -> &CertificateDer<'static> {
        self.ca_cert.der()
    }

    /// PEM string of the root CA certificate (write to `rootCA.pem` for the installer).
    pub fn ca_cert_pem(&self) -> String {
        self.ca_cert.pem()
    }

    // ── Leaf issuance ─────────────────────────────────────────────────────────

    fn issue_leaf(&self, hostname: &str) -> Result<Arc<CertifiedKey>> {
        let leaf_key = KeyPair::generate()
            .context("leaf ECDSA key generation failed")?;

        let mut params =
            CertificateParams::new(vec![hostname.to_owned()])
                .context("leaf cert params failed")?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, hostname);
        params.distinguished_name = dn;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];

        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .context("leaf cert signing failed")?;

        // Convert rcgen outputs to rustls types
        let cert_der: CertificateDer<'static> = leaf_cert.der().clone();
        let pkcs8_der = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        let key_der = PrivateKeyDer::Pkcs8(pkcs8_der);

        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
            .map_err(|e| anyhow::anyhow!("leaf signing key parse failed: {e:?}"))?;

        Ok(Arc::new(CertifiedKey::new(vec![cert_der], signing_key)))
    }

    // ── Cache lookup / miss ───────────────────────────────────────────────────

    /// Return a `CertifiedKey` for `hostname`, issuing a fresh one if absent or expired.
    ///
    /// Fast path (cache hit): `read()` lock — 다수 동시 접근 가능.
    /// Slow path (cache miss): `write()` lock — ECDSA 키 생성 후 삽입.
    pub fn get_or_issue(&self, hostname: &str) -> Result<Arc<CertifiedKey>> {
        // ── Fast path: shared read lock ───────────────────────────────────
        {
            let r = self.cache.read().expect("cert cache rwlock poisoned");
            if let Some(c) = r.get(hostname) {
                if c.deadline > Instant::now() {
                    return Ok(Arc::clone(&c.key));
                }
            }
        } // read lock released

        // ── Slow path: generate cert, then exclusive write lock ───────────
        let key = self.issue_leaf(hostname)?;
        tracing::debug!(hostname, "issued leaf cert");

        let mut w = self.cache.write().expect("cert cache rwlock poisoned");
        // Re-check: another thread may have inserted while we generated.
        if let Some(c) = w.get(hostname) {
            if c.deadline > Instant::now() {
                return Ok(Arc::clone(&c.key));
            }
        }
        w.insert(hostname.to_owned(), Cached {
            key: Arc::clone(&key),
            deadline: Instant::now() + LEAF_TTL,
        });
        Ok(key)
    }
}

// ─── SniCertResolver ─────────────────────────────────────────────────────────

/// rustls `ResolvesServerCert` implementation backed by `CertAuthority`.
pub struct SniCertResolver {
    ca: Arc<CertAuthority>,
}

impl fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SniCertResolver")
    }
}

impl SniCertResolver {
    pub fn new(ca: Arc<CertAuthority>) -> Self {
        Self { ca }
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let hostname = client_hello.server_name()?;
        match self.ca.get_or_issue(hostname) {
            Ok(ck) => Some(ck),
            Err(e) => {
                tracing::error!("cert issue failed for {hostname}: {e:#}");
                None
            }
        }
    }
}

// ─── Helper ──────────────────────────────────────────────────────────────────

/// Build a `rustls::ServerConfig` that resolves certs via `SniCertResolver`.
pub fn make_server_tls_config(ca: Arc<CertAuthority>) -> Arc<ServerConfig> {
    let resolver = Arc::new(SniCertResolver::new(ca));
    Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver),
    )
}
