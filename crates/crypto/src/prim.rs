//! Primitives: randomness, HKDF with the `teisync/v1/` prefix, XChaCha20-Poly1305, SHA-256, HMAC.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CryptoError;

/// 32 secret bytes, zeroised on drop, never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct Secret32(pub(crate) [u8; 32]);

impl std::fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret32(…)")
    }
}

impl Secret32 {
    /// 32 random bytes.
    pub fn random() -> Result<Self, CryptoError> {
        random::<32>().map(Self)
    }

    /// From bytes (loaded from the host's key store).
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    /// The bytes, for the host's key store only.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| CryptoError::Random)?;
    Ok(b)
}

/// `HKDF-SHA256(ikm, info = "teisync/v1/" ‖ purpose ‖ context)`.
pub(crate) fn derive(ikm: &[u8], purpose: &str, context: &[u8]) -> Secret32 {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut info = Vec::with_capacity(11 + purpose.len() + context.len());
    info.extend_from_slice(b"teisync/v1/");
    info.extend_from_slice(purpose.as_bytes());
    info.extend_from_slice(context);
    let mut out = [0u8; 32];
    // 32 bytes is always a valid HKDF-SHA256 output length.
    let _ = hk.expand(&info, &mut out);
    Secret32(out)
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub(crate) fn hmac16(key: &Secret32, msg: &[u8]) -> [u8; 16] {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&key.0).unwrap_or_else(|_| unreachable_hmac());
    m.update(msg);
    let full = m.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

// HMAC accepts keys of any length, so this never runs.
#[allow(clippy::panic)]
pub(crate) fn unreachable_hmac() -> Hmac<Sha256> {
    panic!("HMAC rejected a 32-byte key")
}

pub(crate) fn seal(key: &Secret32, nonce: &[u8; 24], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let c = XChaCha20Poly1305::new_from_slice(&key.0).map_err(|_| CryptoError::Malformed("key"))?;
    c.encrypt(&XNonce::from(*nonce), Payload { msg, aad }).map_err(|_| CryptoError::Malformed("plaintext"))
}

pub(crate) fn open(key: &Secret32, nonce: &[u8; 24], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let c = XChaCha20Poly1305::new_from_slice(&key.0).map_err(|_| CryptoError::Malformed("key"))?;
    c.decrypt(&XNonce::from(*nonce), Payload { msg: ct, aad }).map_err(|_| CryptoError::Decrypt)
}

/// Seals `msg` under a fresh random nonce: `nonce ‖ ciphertext`.
pub(crate) fn seal_framed(key: &Secret32, aad: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let nonce = random::<24>()?;
    Ok([nonce.as_slice(), &seal(key, &nonce, aad, msg)?].concat())
}

/// Opens [`seal_framed`]; `what` names the value in the error when it is too short to hold a nonce.
pub(crate) fn open_framed(
    key: &Secret32,
    aad: &[u8],
    sealed: &[u8],
    what: &'static str,
) -> Result<Vec<u8>, CryptoError> {
    let (nonce, ct) = sealed.split_first_chunk::<24>().ok_or(CryptoError::Malformed(what))?;
    open(key, nonce, aad, ct)
}
