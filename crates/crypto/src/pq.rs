//! The hybrid post-quantum KEM that wraps keys from format 2 on: X25519 and ML-KEM-768 (FIPS 203), both secrets
//! combined through HKDF-SHA256 over every public value of the exchange.
//!
//! ```text
//! encaps(pk_x, pk_m):
//!   e ← random X25519 key; ct_x = e·G; ss_x = X25519(e, pk_x)        (all-zero ss_x is refused)
//!   (ct_m, ss_m) = ML-KEM-768.Encaps(pk_m)
//!   th = SHA-256("teisync/v2/hybrid-kem" ‖ ct_x ‖ pk_x ‖ SHA-256(ct_m) ‖ SHA-256(pk_m))
//!   k  = HKDF-SHA256(salt = th, ikm = ss_m ‖ ss_x, info = "teisync/v1/" ‖ purpose ‖ context)
//! ```
//!
//! The key stays secret while either X25519 or ML-KEM holds (a KDF combiner, as in X-Wing and the HPKE hybrid
//! drafts). Unlike X-Wing it binds the ML-KEM ciphertext and public key too, so the construction doesn't lean on
//! ML-KEM's ciphertext binding; the cost is two SHA-256 calls over about 2 KB.
//!
//! ML-KEM keys derive from a 32-byte seed the account or device already keeps (HKDF to FIPS 203's 64-byte
//! `d ‖ z`), so nothing new is stored and every device of an account derives the same key. The implementation is
//! libcrux's, which is formally verified (hax and F*: panic freedom, functional correctness, secret
//! independence) and ships in Signal and in Firefox's NSS.
//!
//! Sizes: an ML-KEM-768 public key is 1184 bytes, a ciphertext 1088 bytes.

use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PublicKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroize;

use crate::CryptoError;
use crate::prim::{Secret32, random, sha256};

/// Bytes in an ML-KEM-768 public (encapsulation) key.
pub const PQ_PUBLIC_BYTES: usize = 1184;
/// Bytes in an ML-KEM-768 ciphertext.
pub const PQ_CIPHERTEXT_BYTES: usize = 1088;

/// An ML-KEM-768 public key, published next to an X25519 box key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PqPublic(Box<[u8; PQ_PUBLIC_BYTES]>);

impl std::fmt::Debug for PqPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let id = self.kid();
        write!(f, "PqPublic({:02x}{:02x}{:02x}{:02x}…)", id[0], id[1], id[2], id[3])
    }
}

impl PqPublic {
    /// A public key from its bytes. Checks the length and FIPS 203's modulus check.
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let arr = <[u8; PQ_PUBLIC_BYTES]>::try_from(b).map_err(|_| CryptoError::Malformed("ML-KEM public key"))?;
        if !mlkem768::validate_public_key(&MlKem768PublicKey::from(&arr)) {
            return Err(CryptoError::Malformed("ML-KEM public key"));
        }
        Ok(Self(Box::new(arr)))
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8; PQ_PUBLIC_BYTES] {
        &self.0
    }

    /// A short id: the first 16 bytes of its SHA-256.
    pub fn kid(&self) -> [u8; 16] {
        let h = sha256(&[self.0.as_slice()]);
        let mut out = [0u8; 16];
        out.copy_from_slice(&h[..16]);
        out
    }
}

impl Serialize for PqPublic {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0.as_slice())
    }
}

impl<'de> Deserialize<'de> for PqPublic {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v: Vec<u8> = Vec::deserialize(d)?;
        Self::from_bytes(&v).map_err(|_| serde::de::Error::custom("not an ML-KEM-768 public key"))
    }
}

/// An ML-KEM-768 key pair, kept as its 64-byte FIPS 203 seed (zeroised on drop) and its public key.
#[derive(Clone)]
pub(crate) struct PqKeys {
    seed: [u8; 64],
    public: PqPublic,
}

impl Drop for PqKeys {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl PqKeys {
    /// The key pair of `seed` for `purpose`: `d ‖ z = HKDF-SHA256(seed, "teisync/v1/" ‖ purpose)`, 64 bytes.
    pub(crate) fn derive(seed: &Secret32, purpose: &str) -> Self {
        let mut d = [0u8; 64];
        d[..32].copy_from_slice(crate::prim::derive(seed.expose(), purpose, b"d").expose());
        d[32..].copy_from_slice(crate::prim::derive(seed.expose(), purpose, b"z").expose());
        let pair = mlkem768::generate_key_pair(d);
        let (sk, pk) = pair.into_parts();
        let mut sk: [u8; 2400] = sk.into();
        sk.zeroize();
        let pk: [u8; PQ_PUBLIC_BYTES] = pk.into();
        Self { seed: d, public: PqPublic(Box::new(pk)) }
    }

    pub(crate) fn public(&self) -> &PqPublic {
        &self.public
    }

    fn decapsulate(&self, ct: &[u8; PQ_CIPHERTEXT_BYTES]) -> [u8; 32] {
        let (sk, _) = mlkem768::generate_key_pair(self.seed).into_parts();
        let ss = mlkem768::decapsulate(&sk, &MlKem768Ciphertext::from(ct));
        let mut sk: [u8; 2400] = sk.into();
        sk.zeroize();
        ss
    }
}

/// The public half of one hybrid encapsulation: the X25519 ephemeral key and the ML-KEM ciphertext.
pub(crate) struct Encapsulated {
    pub(crate) ct_x: [u8; 32],
    pub(crate) ct_m: Box<[u8; PQ_CIPHERTEXT_BYTES]>,
}

fn transcript(ct_x: &[u8; 32], pk_x: &[u8; 32], ct_m: &[u8], pk_m: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"teisync/v2/hybrid-kem");
    h.update(ct_x);
    h.update(pk_x);
    h.update(Sha256::digest(ct_m));
    h.update(Sha256::digest(pk_m));
    h.finalize().into()
}

fn combine(ss_m: &[u8; 32], ss_x: &[u8; 32], th: &[u8; 32], purpose: &str, ctx: &[u8]) -> Secret32 {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(ss_m);
    ikm[32..].copy_from_slice(ss_x);
    let hk = hkdf::Hkdf::<Sha256>::new(Some(th), &ikm);
    ikm.zeroize();
    let mut info = Vec::with_capacity(11 + purpose.len() + ctx.len());
    info.extend_from_slice(b"teisync/v1/");
    info.extend_from_slice(purpose.as_bytes());
    info.extend_from_slice(ctx);
    let mut out = [0u8; 32];
    // 32 bytes is always a valid HKDF-SHA256 output length.
    let _ = hk.expand(&info, &mut out);
    Secret32::from_bytes(out)
}

/// Encapsulates to `pk_x` and `pk_m`: the key both sides derive for `purpose` and `ctx`, and what to send.
pub(crate) fn encapsulate(
    pk_x: &[u8; 32],
    pk_m: &PqPublic,
    purpose: &str,
    ctx: &[u8],
) -> Result<(Secret32, Encapsulated), CryptoError> {
    let e = StaticSecret::from(random::<32>()?);
    let eph = XPublic::from(&e).to_bytes();
    let dh = e.diffie_hellman(&XPublic::from(*pk_x));
    if !dh.was_contributory() {
        return Err(CryptoError::Malformed("box public key"));
    }
    let mut dh_ss = dh.to_bytes();
    let (ct, mut kem_ss) = mlkem768::encapsulate(&MlKem768PublicKey::from(pk_m.as_bytes()), random::<32>()?);
    let ct_m: [u8; PQ_CIPHERTEXT_BYTES] = ct.into();
    let th = transcript(&eph, pk_x, &ct_m, pk_m.as_bytes());
    let k = combine(&kem_ss, &dh_ss, &th, purpose, ctx);
    dh_ss.zeroize();
    kem_ss.zeroize();
    Ok((k, Encapsulated { ct_x: eph, ct_m: Box::new(ct_m) }))
}

/// Decapsulates `enc` with the X25519 secret `sk_x` (whose public key is `pk_x`) and the ML-KEM keys `pq`.
pub(crate) fn decapsulate(
    sk_x: &[u8; 32],
    pk_x: &[u8; 32],
    pq: &PqKeys,
    enc: &Encapsulated,
    purpose: &str,
    ctx: &[u8],
) -> Result<Secret32, CryptoError> {
    let dh = StaticSecret::from(*sk_x).diffie_hellman(&XPublic::from(enc.ct_x));
    if !dh.was_contributory() {
        return Err(CryptoError::Decrypt);
    }
    let mut dh_ss = dh.to_bytes();
    let mut kem_ss = pq.decapsulate(&enc.ct_m);
    let th = transcript(&enc.ct_x, pk_x, enc.ct_m.as_slice(), pq.public().as_bytes());
    let k = combine(&kem_ss, &dh_ss, &th, purpose, ctx);
    dh_ss.zeroize();
    kem_ss.zeroize();
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_derive_the_same_key_and_any_change_breaks_it() {
        let seed = Secret32::from_bytes([3; 32]);
        let pq = PqKeys::derive(&seed, "t");
        assert_eq!(pq.public(), PqKeys::derive(&seed, "t").public(), "derivation is stable");
        assert_ne!(pq.public(), PqKeys::derive(&seed, "u").public());
        let sk_x = StaticSecret::from([9; 32]);
        let pk_x = XPublic::from(&sk_x).to_bytes();
        let (k, enc) = encapsulate(&pk_x, pq.public(), "p", b"c").unwrap();
        let got = decapsulate(&sk_x.to_bytes(), &pk_x, &pq, &enc, "p", b"c").unwrap();
        assert_eq!(k, got);
        assert_ne!(decapsulate(&sk_x.to_bytes(), &pk_x, &pq, &enc, "p", b"d").unwrap(), k, "context is bound");
        let mut bad = Encapsulated { ct_x: enc.ct_x, ct_m: enc.ct_m.clone() };
        bad.ct_m[0] ^= 1;
        assert_ne!(decapsulate(&sk_x.to_bytes(), &pk_x, &pq, &bad, "p", b"c").unwrap(), k, "ML-KEM ciphertext");
        let other = PqKeys::derive(&Secret32::from_bytes([4; 32]), "t");
        assert_ne!(decapsulate(&sk_x.to_bytes(), &pk_x, &other, &enc, "p", b"c").unwrap(), k, "ML-KEM key");
        let bytes = postcard::to_stdvec(pq.public()).unwrap();
        assert_eq!(bytes.len(), PQ_PUBLIC_BYTES + 2);
        assert_eq!(&postcard::from_bytes::<PqPublic>(&bytes).unwrap(), pq.public());
        assert!(PqPublic::from_bytes(&[0xff; PQ_PUBLIC_BYTES]).is_err(), "coefficients above q are refused");
        assert!(encapsulate(&[0; 32], pq.public(), "p", b"c").is_err(), "a low-order X25519 key is refused");
    }
}
