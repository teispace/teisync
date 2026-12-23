//! Verification keys with their allowed algorithms, from the configuration or a JWKS.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, KeyOperations, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey};

use crate::config::StaticKey;
use crate::error::AuthError;

/// HMAC secrets shorter than this are refused (RFC 7518 §3.2).
const MIN_HMAC_SECRET: usize = 32;

/// One key and the algorithms a token may use with it.
#[derive(Clone, Debug)]
pub(crate) struct VerifyKey {
    pub(crate) kid: Option<String>,
    pub(crate) key: DecodingKey,
    pub(crate) algs: Vec<Algorithm>,
}

impl VerifyKey {
    /// A configured key. Errors name the problem, never the key.
    pub(crate) fn from_static(k: &StaticKey) -> Result<Self, AuthError> {
        let (kid, key, alg) = match k {
            StaticKey::Ed25519 { kid, public_key } => (kid, DecodingKey::from_ed_der(public_key), Algorithm::EdDSA),
            StaticKey::Rs256Pem { kid, pem } => (
                kid,
                DecodingKey::from_rsa_pem(pem.as_bytes())
                    .map_err(|_| AuthError::Config("an RS256 key is not a valid PEM public key".into()))?,
                Algorithm::RS256,
            ),
            StaticKey::Es256Pem { kid, pem } => (
                kid,
                DecodingKey::from_ec_pem(pem.as_bytes())
                    .map_err(|_| AuthError::Config("an ES256 key is not a valid PEM public key".into()))?,
                Algorithm::ES256,
            ),
            StaticKey::Hs256DevOnly { kid, secret } => {
                if secret.len() < MIN_HMAC_SECRET {
                    return Err(AuthError::Config("an HS256 secret must be at least 32 bytes".into()));
                }
                (
                    kid,
                    DecodingKey::from_secret(secret)
                        .map_err(|_| AuthError::Config("an HS256 secret is invalid".into()))?,
                    Algorithm::HS256,
                )
            }
        };
        Ok(Self { kid: kid.clone(), key, algs: vec![alg] })
    }

    /// The RSA key of a PEM X.509 certificate, for `RS256` under key id `kid`; `None` for anything else (another
    /// PEM type, a non-RSA certificate, bad encoding).
    pub(crate) fn from_x509_pem(kid: String, pem: &str) -> Option<Self> {
        if !pem.trim_start().starts_with("-----BEGIN CERTIFICATE-----") {
            return None;
        }
        let key = DecodingKey::from_rsa_pem(pem.as_bytes()).ok()?;
        Some(Self { kid: Some(kid), key, algs: vec![Algorithm::RS256] })
    }

    /// A key from a JWKS, or `None` when it isn't a usable signature key. Symmetric keys are never used.
    pub(crate) fn from_jwk(jwk: &Jwk) -> Option<Self> {
        if matches!(jwk.common.public_key_use, Some(PublicKeyUse::Encryption | PublicKeyUse::Other(_))) {
            return None;
        }
        if let Some(ops) = &jwk.common.key_operations
            && !ops.iter().any(|o| matches!(o, KeyOperations::Verify))
        {
            return None;
        }
        let family: &[Algorithm] = match &jwk.algorithm {
            AlgorithmParameters::RSA(_) => &[
                Algorithm::RS256,
                Algorithm::RS384,
                Algorithm::RS512,
                Algorithm::PS256,
                Algorithm::PS384,
                Algorithm::PS512,
            ],
            AlgorithmParameters::EllipticCurve(p) => match p.curve {
                EllipticCurve::P256 => &[Algorithm::ES256],
                EllipticCurve::P384 => &[Algorithm::ES384],
                _ => return None,
            },
            AlgorithmParameters::OctetKeyPair(p) => {
                // The verifier slices the first 32 bytes, so a short key must never reach it.
                let ok = p.curve == EllipticCurve::Ed25519
                    && URL_SAFE_NO_PAD.decode(p.x.trim_end_matches('=')).is_ok_and(|x| x.len() == 32);
                if !ok {
                    return None;
                }
                &[Algorithm::EdDSA]
            }
            // `oct` (HMAC) keys in a JWKS are never trusted, and unknown key types are skipped.
            _ => return None,
        };
        let algs = match jwk.common.key_algorithm {
            None => family.to_vec(),
            Some(ka) => {
                let alg = Algorithm::try_from(ka).ok()?;
                if !family.contains(&alg) {
                    return None;
                }
                vec![alg]
            }
        };
        let key = DecodingKey::from_jwk(jwk).ok()?;
        Some(Self { kid: jwk.common.key_id.clone(), key, algs })
    }
}
