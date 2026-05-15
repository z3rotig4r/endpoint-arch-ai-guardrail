//! RS256 JWT signer for Architecture B audit tokens.
//!
//! # 메모리 제로화 설계
//!
//! `jsonwebtoken::EncodingKey` 는 내부 `Vec<u8>`에 DER 바이트를 보유하며
//! `Zeroize` 를 구현하지 않습니다.  이를 우회하기 위해:
//!
//! 1. 원시 PKCS#8 DER을 `Zeroizing<Vec<u8>>`(= `key_der`)에 보관.
//! 2. `sign_token()` 호출마다 `EncodingKey::from_rsa_der(&key_der)` 로 재구성
//!    → 로컬 변수로 생성되어 스택 프레임 종료 시 drop.
//! 3. `JwtSigner` drop 시 `key_der` 가 자동 제로화(Zeroizing).
//!
//! `EncodingKey` 재구성 오버헤드는 ~0.05 ms (RSA DER 파싱만 수행).
//! JWT 서명은 요청당 1회이므로 허용 범위.
//!
//! # 안티 리플레이
//!
//! 페이로드에 `qhash`(SHA-256 16자 hex) 포함 — 동일 쿼리 토큰만 허용.
//! `exp = iat + 30s` — 토큰 탈취 후 재사용 불가.

use std::time::SystemTime;

use anyhow::{Context, Result};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use rsa::pkcs8::EncodePrivateKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const RSA_BITS: usize = 2048;
const JWT_EXPIRY_SECS: u64 = 30;

// ─── JWT payload ─────────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize)]
struct Claims {
    sub: String,
    qhash: String,
    iat: u64,
    exp: u64,
}

// ─── JwtSigner ───────────────────────────────────────────────────────────────

/// RS256 JWT 서명기.
///
/// - `key_der`: PKCS#8 DER 바이트를 `Zeroizing<Vec<u8>>`로 보관 — drop 시 제로화 보장.
/// - `sign_token()` 호출마다 `EncodingKey` 를 로컬 재구성하여 키 노출 최소화.
///
/// `Arc<JwtSigner>` 로 공유하고 `spawn_blocking` 에서 사용.
pub struct JwtSigner {
    /// PKCS#8 DER — zeroed on drop.
    key_der: Zeroizing<Vec<u8>>,
    node_id: String,
}

impl JwtSigner {
    /// RSA-2048 키 쌍을 생성하고 DER을 `Zeroizing<Vec<u8>>`에 보관.
    ///
    /// CPU-bound (~100 ms) — `tokio::task::spawn_blocking`으로 호출.
    pub fn generate(node_id: String) -> Result<Self> {
        let mut rng = OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, RSA_BITS)
            .context("RSA-2048 key generation failed")?;

        // SecretDocument wraps Zeroizing<Vec<u8>> internally.
        // We extract the raw bytes into our own Zeroizing wrapper.
        let der_doc = private_key
            .to_pkcs8_der()
            .context("PKCS8 DER serialization failed")?;
        let key_der = Zeroizing::new(der_doc.as_bytes().to_vec());
        // der_doc drops here — SecretDocument zeroizes its internal buffer.

        tracing::info!(node_id, "JWT signer ready (RS256/2048, Zeroizing key_der)");
        Ok(Self { key_der, node_id })
    }

    /// `qhash`를 포함한 RS256 JWT 발행. 만료: 30초.
    ///
    /// 호출마다 `EncodingKey`를 로컬 재구성 → 함수 종료 시 drop.
    /// key_der 자체는 JwtSigner 수명 동안 Zeroizing 보호.
    pub fn sign_token(&self, qhash: &str) -> Result<String> {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_secs();

        let claims = Claims {
            sub: self.node_id.clone(),
            qhash: qhash.to_owned(),
            iat: now,
            exp: now + JWT_EXPIRY_SECS,
        };

        // EncodingKey is a local — dropped at end of this scope.
        let encoding_key = EncodingKey::from_rsa_der(&self.key_der);
        encode(&Header::new(Algorithm::RS256), &claims, &encoding_key)
            .context("JWT encode (RS256) failed")
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }
}
