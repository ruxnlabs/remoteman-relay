//! Peer certificate verification, challenge table, token auth, and host allowlist.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::parse_x509_certificate;

use crate::wire::{
    ERR_BAD_CERT, ERR_BAD_SIG, ERR_BAD_TOKEN, ERR_EXPIRED, ERR_NOT_ALLOWED, auth_transcript,
};

pub const CHALLENGE_TTL: Duration = Duration::from_secs(10);
pub const MAX_PENDING_CHALLENGES: usize = 4096;

#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    pub token_secret: Option<Vec<u8>>,
    pub token_pubkey: Option<[u8; 32]>,
    pub allow_hosts: Option<HashSet<[u8; 32]>>,
    pub public_addr: Option<SocketAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BearerClaims {
    pub exp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_host_fp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_fp: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PendingChallenge {
    pub from: SocketAddr,
    pub cert_der: Vec<u8>,
    pub fp: [u8; 32],
    pub allowed_host_fp: Option<[u8; 32]>,
    pub created: Instant,
}

#[derive(Debug, Default)]
pub struct ChallengeTable {
    entries: HashMap<[u8; 32], PendingChallenge>,
}

impl ChallengeTable {
    pub fn prune(&mut self, now: Instant) {
        self.entries
            .retain(|_, v| now.saturating_duration_since(v.created) <= CHALLENGE_TTL);
    }

    pub fn issue(
        &mut self,
        now: Instant,
        from: SocketAddr,
        cert_der: Vec<u8>,
        fp: [u8; 32],
        allowed_host_fp: Option<[u8; 32]>,
    ) -> Option<[u8; 32]> {
        if self.entries.len() >= MAX_PENDING_CHALLENGES {
            self.prune(now);
            if self.entries.len() >= MAX_PENDING_CHALLENGES {
                return None;
            }
        }
        let mut nonce = [0u8; 32];
        if getrandom::getrandom(&mut nonce).is_err() {
            return None;
        }
        self.entries.insert(
            nonce,
            PendingChallenge {
                from,
                cert_der,
                fp,
                allowed_host_fp,
                created: now,
            },
        );
        Some(nonce)
    }

    pub fn take(&mut self, nonce: &[u8; 32], now: Instant) -> Option<PendingChallenge> {
        let entry = self.entries.remove(nonce)?;
        if now.saturating_duration_since(entry.created) > CHALLENGE_TTL {
            return None;
        }
        Some(entry)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub fn load_allow_hosts(path: &Path) -> Result<HashSet<[u8; 32]>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read allow-hosts {}", path.display()))?;
    let mut set = HashSet::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let fp = decode_fp_hex(trimmed).with_context(|| {
            format!(
                "{}:{}: invalid SHA-256 fingerprint",
                path.display(),
                idx + 1
            )
        })?;
        set.insert(fp);
    }
    Ok(set)
}

pub fn decode_fp_hex(s: &str) -> Result<[u8; 32]> {
    let trimmed = s.trim();
    if trimmed.len() != 64 {
        bail!("expected 64 hex chars, got {}", trimmed.len());
    }
    let bytes = hex::decode(trimmed).context("decode hex fingerprint")?;
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&bytes);
    Ok(fp)
}

pub fn cert_fingerprint(cert_der: &[u8]) -> [u8; 32] {
    Sha256::digest(cert_der).into()
}

pub fn check_allowlist(fp: &[u8; 32], cfg: &AuthConfig) -> Result<(), (u8, &'static str)> {
    if let Some(allowed) = &cfg.allow_hosts
        && !allowed.contains(fp)
    {
        return Err((ERR_NOT_ALLOWED, "peer fingerprint not in allowlist"));
    }
    Ok(())
}

pub fn validate_token(
    token: &[u8],
    peer_fp: &[u8; 32],
    cfg: &AuthConfig,
    now_unix: u64,
) -> Result<Option<[u8; 32]>, (u8, &'static str)> {
    if cfg.token_secret.is_none() && cfg.token_pubkey.is_none() {
        return Ok(None);
    }
    if let Some(secret) = &cfg.token_secret
        && ct_secret_eq(token, secret)
    {
        return Ok(None);
    }
    if let Some(pubkey) = &cfg.token_pubkey
        && let Ok(token_str) = std::str::from_utf8(token)
        && token_str.starts_with("rmt1.")
    {
        return validate_bearer_token(token_str, peer_fp, pubkey, now_unix);
    }
    Err((ERR_BAD_TOKEN, "invalid relay token"))
}

fn ct_secret_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0 && a.len() == b.len()
}

fn validate_bearer_token(
    token: &str,
    peer_fp: &[u8; 32],
    pubkey: &[u8; 32],
    now_unix: u64,
) -> Result<Option<[u8; 32]>, (u8, &'static str)> {
    let rest = token
        .strip_prefix("rmt1.")
        .ok_or((ERR_BAD_TOKEN, "malformed bearer token"))?;
    let (payload_b64, sig_b64) = rest
        .split_once('.')
        .ok_or((ERR_BAD_TOKEN, "malformed bearer token"))?;
    if payload_b64.is_empty() || sig_b64.contains('.') {
        return Err((ERR_BAD_TOKEN, "malformed bearer token"));
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| (ERR_BAD_TOKEN, "bad bearer token signature encoding"))?;
    let signed_part = format!("rmt1.{payload_b64}");
    UnparsedPublicKey::new(&signature::ED25519, pubkey)
        .verify(signed_part.as_bytes(), &sig_bytes)
        .map_err(|_| (ERR_BAD_TOKEN, "invalid bearer token signature"))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| (ERR_BAD_TOKEN, "bad bearer token payload"))?;
    let claims: BearerClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| (ERR_BAD_TOKEN, "invalid bearer token claims"))?;

    if claims.exp <= now_unix {
        return Err((ERR_EXPIRED, "bearer token expired"));
    }
    if let Some(bound_peer) = &claims.peer_fp {
        let expected =
            decode_fp_hex(bound_peer).map_err(|_| (ERR_BAD_TOKEN, "invalid bearer peer_fp"))?;
        if &expected != peer_fp {
            return Err((ERR_NOT_ALLOWED, "bearer token bound to different peer"));
        }
    }
    let allowed_host_fp = match &claims.allowed_host_fp {
        Some(host_hex) => Some(
            decode_fp_hex(host_hex)
                .map_err(|_| (ERR_BAD_TOKEN, "invalid bearer allowed_host_fp"))?,
        ),
        None => None,
    };
    Ok(allowed_host_fp)
}

pub fn check_cert_spki(cert_der: &[u8]) -> Result<(), (u8, &'static str)> {
    let (rest, cert) =
        parse_x509_certificate(cert_der).map_err(|_| (ERR_BAD_CERT, "invalid X.509 DER"))?;
    if !rest.is_empty() {
        return Err((ERR_BAD_CERT, "trailing bytes in X.509 DER"));
    }
    spki_verify_alg(cert.public_key()).map(|_| ())
}

pub fn verify_cert_signature(
    cert_der: &[u8],
    message: &[u8],
    sig: &[u8],
) -> Result<[u8; 32], (u8, &'static str)> {
    let (rest, cert) =
        parse_x509_certificate(cert_der).map_err(|_| (ERR_BAD_CERT, "invalid X.509 DER"))?;
    if !rest.is_empty() {
        return Err((ERR_BAD_CERT, "trailing bytes in X.509 DER"));
    }
    let spki = cert.public_key();
    let alg = spki_verify_alg(spki)?;
    UnparsedPublicKey::new(alg, spki.subject_public_key.data.as_ref())
        .verify(message, sig)
        .map_err(|_| (ERR_BAD_SIG, "invalid auth signature"))?;
    Ok(cert_fingerprint(cert_der))
}

pub fn verify_auth_for_socket(
    cert_der: &[u8],
    nonce: &[u8; 32],
    sig: &[u8],
    from: SocketAddr,
    local_addr: SocketAddr,
    public_addr: Option<SocketAddr>,
) -> Result<[u8; 32], (u8, &'static str)> {
    if let Some(addr) = public_addr {
        let msg = auth_transcript(nonce, addr);
        return verify_cert_signature(cert_der, &msg, sig);
    }
    if !local_addr.ip().is_unspecified() {
        let msg = auth_transcript(nonce, local_addr);
        return verify_cert_signature(cert_der, &msg, sig);
    }
    // Wildcard bind (`0.0.0.0:P` or `[::]:P`) without `--public-addr`: accept peer-addressed
    // transcript (e.g. `127.0.0.1:P` or `::1:P` on loopback) or the literal bound address.
    let candidate = SocketAddr::new(from.ip(), local_addr.port());
    let msg = auth_transcript(nonce, candidate);
    if let Ok(fp) = verify_cert_signature(cert_der, &msg, sig) {
        return Ok(fp);
    }
    let fallback = auth_transcript(nonce, local_addr);
    verify_cert_signature(cert_der, &fallback, sig)
}

fn spki_verify_alg(
    spki: &x509_parser::x509::SubjectPublicKeyInfo<'_>,
) -> Result<&'static dyn VerificationAlgorithm, (u8, &'static str)> {
    let oid = spki.algorithm.algorithm.to_id_string();
    match oid.as_str() {
        // id-ecPublicKey
        "1.2.840.10045.2.1" => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string())
                .ok_or((ERR_BAD_CERT, "missing EC curve OID"))?;
            match curve.as_str() {
                "1.2.840.10045.3.1.7" => Ok(&signature::ECDSA_P256_SHA256_ASN1),
                "1.3.132.0.34" => Ok(&signature::ECDSA_P384_SHA384_ASN1),
                _ => Err((ERR_BAD_CERT, "unsupported EC curve")),
            }
        }
        // id-Ed25519
        "1.3.101.112" => Ok(&signature::ED25519),
        // rsaEncryption
        "1.2.840.113549.1.1.1" => Ok(&signature::RSA_PSS_2048_8192_SHA256),
        _ => Err((ERR_BAD_CERT, "unsupported certificate public key algorithm")),
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn sign_bearer_token(
    keypair: &signature::Ed25519KeyPair,
    claims: &BearerClaims,
) -> Result<String> {
    let json = serde_json::to_vec(claims)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(json);
    let signing_input = format!("rmt1.{payload_b64}");
    let sig = keypair.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    Ok(format!("{signing_input}.{sig_b64}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    #[allow(deprecated)]
    fn sign_with_rcgen_key(key_der: &[u8], msg: &[u8]) -> Vec<u8> {
        let provider = rustls::crypto::ring::default_provider();
        let signing = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                key_der.to_vec(),
            )))
            .unwrap();
        let signer = signing
            .choose_scheme(&[
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA256,
            ])
            .unwrap();
        signer.sign(msg).unwrap()
    }

    #[test]
    fn verifies_rcgen_cert_signature_and_rejects_tamper() {
        let cert = rcgen::generate_simple_self_signed(vec!["remoteman".to_owned()]).unwrap();
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.key_pair.serialize_der();
        let relay_addr: SocketAddr = "127.0.0.1:3478".parse().unwrap();
        let nonce = [7u8; 32];
        let msg = auth_transcript(&nonce, relay_addr);
        let sig = sign_with_rcgen_key(&key_der, &msg);

        let fp = verify_cert_signature(&cert_der, &msg, &sig).unwrap();
        assert_eq!(fp, cert_fingerprint(&cert_der));

        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0xff;
        assert!(verify_cert_signature(&cert_der, &msg, &bad_sig).is_err());

        let wrong_addr: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let wrong_msg = auth_transcript(&nonce, wrong_addr);
        assert!(verify_cert_signature(&cert_der, &wrong_msg, &sig).is_err());
    }

    #[test]
    fn bearer_token_validates_expiry_and_host_fp() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(kp.public_key().as_ref());

        let peer_fp = [0x11u8; 32];
        let host_fp = [0x22u8; 32];
        let cfg = AuthConfig {
            token_secret: None,
            token_pubkey: Some(pubkey),
            allow_hosts: None,
            public_addr: None,
        };

        let valid = sign_bearer_token(
            &kp,
            &BearerClaims {
                exp: 2000,
                allowed_host_fp: Some(hex::encode(host_fp)),
                peer_fp: None,
            },
        )
        .unwrap();
        assert_eq!(
            validate_token(valid.as_bytes(), &peer_fp, &cfg, 1000).unwrap(),
            Some(host_fp)
        );
        assert_eq!(
            validate_token(valid.as_bytes(), &peer_fp, &cfg, 2000)
                .unwrap_err()
                .0,
            ERR_EXPIRED
        );
    }

    #[test]
    fn challenge_table_single_use_and_expiry() {
        let mut table = ChallengeTable::default();
        let t0 = Instant::now();
        let addr: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let nonce = table
            .issue(t0, addr, vec![1, 2, 3], [0xaa; 32], None)
            .unwrap();
        assert!(table.take(&nonce, t0 + Duration::from_secs(1)).is_some());
        assert!(table.take(&nonce, t0 + Duration::from_secs(1)).is_none());

        let nonce2 = table
            .issue(t0, addr, vec![1, 2, 3], [0xbb; 32], None)
            .unwrap();
        assert!(
            table
                .take(&nonce2, t0 + CHALLENGE_TTL + Duration::from_secs(1))
                .is_none()
        );
    }
}
