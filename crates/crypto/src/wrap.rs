//! Wrapping keys to an account or device (design §7.3). MLS can replace the delivery later without touching data.
//!
//! Two formats ([`Wrap`]):
//!
//! - **1, classic** ([`Sealed`]): HPKE (RFC 9180, base mode, X25519 + HKDF-SHA256 + ChaCha20-Poly1305). Every wrap
//!   made before format 2 is one, and they all still open.
//! - **2, hybrid** ([`HybridSealed`]): X25519 and ML-KEM-768 combined through HKDF ([`crate::pq`]), then
//!   XChaCha20-Poly1305. Made whenever the recipient published an ML-KEM key ([`Recipient::pq`]); there is no way
//!   to ask for a classic wrap to such a recipient.
//!
//! Sizes for a 32-byte key, postcard-encoded: format 1 is 113 bytes ([`Sealed`]), format 2 is 1203
//! ([`HybridSealed`]); as a [`Wrap`] each takes one more byte for its tag.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};
use teisync_foundation::SpaceId;

use crate::CryptoError;
use crate::keys::{AccountKeys, BoxKem, BoxKeys, BoxPublic, BoxSecret, DeviceKeys, EpochKey};
use crate::pq::{self, Encapsulated, PQ_CIPHERTEXT_BYTES, PqKeys, PqPublic};
use crate::prim::{Secret32, open, seal};

type Encapped = <BoxKem as hpke::Kem>::EncappedKey;

/// A secret sealed to one recipient's box key (format 1, classic).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Sealed {
    /// The recipient's box public key (so the recipient finds its wraps).
    pub recipient: BoxPublic,
    /// The HPKE encapsulated key.
    pub enc: [u8; 32],
    /// The ciphertext.
    pub ct: Vec<u8>,
}

/// A secret sealed to one recipient with the hybrid KEM (format 2).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct HybridSealed {
    /// The recipient's X25519 box key (so the recipient finds its wraps).
    pub recipient: BoxPublic,
    /// The X25519 ephemeral public key.
    pub enc: [u8; 32],
    /// The ML-KEM-768 ciphertext (1088 bytes).
    pub pq_ct: Vec<u8>,
    /// XChaCha20-Poly1305 ciphertext of the secret under the combined key (nonce zero: each key seals once).
    pub ct: Vec<u8>,
}

/// A sealed secret in either format. The postcard tag is the format: `0` classic, `1` hybrid.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Wrap {
    /// Format 1: X25519 HPKE.
    Classic(Sealed),
    /// Format 2: X25519 + ML-KEM-768.
    Hybrid(HybridSealed),
}

impl Wrap {
    /// The recipient's X25519 box key.
    pub fn recipient(&self) -> BoxPublic {
        match self {
            Self::Classic(s) => s.recipient,
            Self::Hybrid(s) => s.recipient,
        }
    }

    /// Whether it is the hybrid format.
    pub fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }
}

/// Who a wrap is for: an X25519 box key, and the ML-KEM key published with it, if any.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Recipient {
    /// The X25519 box key.
    pub boxk: BoxPublic,
    /// The ML-KEM-768 key published with it: wraps to it are hybrid.
    pub pq: Option<PqPublic>,
}

impl Recipient {
    /// A recipient that published no ML-KEM key yet (it gets classic wraps until it does).
    pub fn classic(boxk: BoxPublic) -> Self {
        Self { boxk, pq: None }
    }

    /// A recipient with both keys.
    pub fn hybrid(boxk: BoxPublic, pq: PqPublic) -> Self {
        Self { boxk, pq: Some(pq) }
    }
}

/// What opens a wrap: an X25519 box secret, its public key, and the ML-KEM keys published with it.
pub(crate) struct Holder<'a> {
    pub(crate) sk: &'a BoxSecret,
    pub(crate) pk: BoxPublic,
    pub(crate) pq: &'a PqKeys,
}

const HYBRID_AAD: &[u8] = b"teisync/v2/wrap";

/// Seals `secret` to `to` for `purpose` and `ctx`: hybrid when `to` has an ML-KEM key, classic otherwise.
pub fn seal_wrap(to: &Recipient, purpose: &str, ctx: &[u8], secret: &[u8]) -> Result<Wrap, CryptoError> {
    let Some(pq_pk) = &to.pq else {
        return Ok(Wrap::Classic(seal_to(to.boxk, purpose, ctx, secret)?));
    };
    let (k, enc) = pq::encapsulate(&to.boxk.0, pq_pk, purpose, ctx)?;
    let ct = seal(&k, &[0; 24], HYBRID_AAD, secret)?;
    Ok(Wrap::Hybrid(HybridSealed { recipient: to.boxk, enc: enc.ct_x, pq_ct: enc.ct_m.to_vec(), ct }))
}

/// Opens `w` with `h`. With `require_hybrid`, a classic wrap is refused (a downgrade).
pub(crate) fn open_wrap(
    h: &Holder<'_>,
    w: &Wrap,
    purpose: &str,
    ctx: &[u8],
    require_hybrid: bool,
) -> Result<Vec<u8>, CryptoError> {
    if w.recipient() != h.pk {
        return Err(CryptoError::Decrypt);
    }
    match w {
        Wrap::Classic(_) if require_hybrid => Err(CryptoError::Decrypt),
        Wrap::Classic(s) => open_with(h.sk, s, purpose, ctx),
        Wrap::Hybrid(s) => {
            let ct_m = <[u8; PQ_CIPHERTEXT_BYTES]>::try_from(s.pq_ct.as_slice())
                .map_err(|_| CryptoError::Malformed("ML-KEM ciphertext"))?;
            let enc = Encapsulated { ct_x: s.enc, ct_m: Box::new(ct_m) };
            let mut sk = [0u8; 32];
            sk.copy_from_slice(&h.sk.to_bytes());
            let k = pq::decapsulate(&sk, &h.pk.0, h.pq, &enc, purpose, ctx);
            zeroize::Zeroize::zeroize(&mut sk);
            open(&k?, &[0; 24], HYBRID_AAD, &s.ct)
        }
    }
}

fn info(purpose: &str, ctx: &[u8]) -> Vec<u8> {
    [b"teisync/v1/".as_slice(), purpose.as_bytes(), ctx].concat()
}

/// Seals `secret` to `recipient` with format 1 for `purpose` and context `ctx` (both bound into the encryption).
/// Only device links use it directly; everything else goes through [`seal_wrap`].
pub fn seal_to(recipient: BoxPublic, purpose: &str, ctx: &[u8], secret: &[u8]) -> Result<Sealed, CryptoError> {
    let pk = recipient.to_hpke()?;
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, BoxKem>(
        &OpModeS::Base,
        &pk,
        &info(purpose, ctx),
        secret,
        b"",
    )
    .map_err(|_| CryptoError::Malformed("seal"))?;
    let mut e = [0u8; 32];
    e.copy_from_slice(&enc.to_bytes());
    Ok(Sealed { recipient, enc: e, ct })
}

/// Opens `s`, sealed to `keys` for `purpose` and `ctx`.
pub(crate) fn open_sealed(keys: &BoxKeys, s: &Sealed, purpose: &str, ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if s.recipient != keys.public() {
        return Err(CryptoError::Decrypt);
    }
    open_with(keys.secret(), s, purpose, ctx)
}

fn open_with(sk: &BoxSecret, s: &Sealed, purpose: &str, ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let enc = Encapped::from_bytes(&s.enc).map_err(|_| CryptoError::Malformed("encapsulated key"))?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, BoxKem>(
        &OpModeR::Base,
        sk,
        &enc,
        &info(purpose, ctx),
        &s.ct,
        b"",
    )
    .map_err(|_| CryptoError::Decrypt)
}

/// Opens a secret sealed to this account (either format).
pub fn open_for_account(keys: &AccountKeys, w: &Wrap, purpose: &str, ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    open_wrap(&keys.holder(), w, purpose, ctx, false)
}

/// Opens a secret sealed to this device in format 1 (device links).
pub fn open_for_device(keys: &DeviceKeys, s: &Sealed, purpose: &str, ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    open_with(keys.box_secret(), s, purpose, ctx)
}

fn epoch_ctx(space: SpaceId, epoch: u32) -> Vec<u8> {
    [space.as_bytes().as_slice(), &epoch.to_be_bytes()].concat()
}

/// Wraps an epoch key to a member account: hybrid when it published an ML-KEM key.
pub fn wrap_epoch(key: &EpochKey, member: &Recipient) -> Result<Wrap, CryptoError> {
    seal_wrap(member, "wrap", &epoch_ctx(key.space, key.epoch), key.secret().expose())
}

/// Unwraps an epoch key sealed to this account's box key derived from the root (either format).
pub fn unwrap_epoch(keys: &AccountKeys, space: SpaceId, epoch: u32, w: &Wrap) -> Result<EpochKey, CryptoError> {
    epoch_from(&open_wrap(&keys.holder(), w, "wrap", &epoch_ctx(space, epoch), false)?, space, epoch)
}

/// Unwraps an epoch key sealed to one of the account's random box keys (either format).
pub fn unwrap_epoch_box(keys: &BoxKeys, space: SpaceId, epoch: u32, w: &Wrap) -> Result<EpochKey, CryptoError> {
    epoch_from(&open_wrap(&keys.holder(), w, "wrap", &epoch_ctx(space, epoch), false)?, space, epoch)
}

fn epoch_from(b: &[u8], space: SpaceId, epoch: u32) -> Result<EpochKey, CryptoError> {
    let arr = <[u8; 32]>::try_from(b).map_err(|_| CryptoError::Malformed("epoch key"))?;
    Ok(EpochKey::from_bytes(space, epoch, Secret32::from_bytes(arr)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hybrid_of(keys: &AccountKeys) -> Recipient {
        Recipient::hybrid(keys.box_public(), keys.pq_public().clone())
    }

    #[test]
    fn wrap_unwrap_and_context_binding() {
        let alice = AccountKeys::generate().unwrap();
        let bob = AccountKeys::generate().unwrap();
        let key = EpochKey::generate(SpaceId::new_v7(1), 2).unwrap();
        for to in [Recipient::classic(alice.box_public()), hybrid_of(&alice)] {
            let w = wrap_epoch(&key, &to).unwrap();
            assert_eq!(w.is_hybrid(), to.pq.is_some());
            let got = unwrap_epoch(&alice, key.space, 2, &w).unwrap();
            assert_eq!(got.secret(), key.secret());
            assert_eq!(unwrap_epoch(&bob, key.space, 2, &w).unwrap_err(), CryptoError::Decrypt, "wrong recipient");
            assert_eq!(unwrap_epoch(&alice, key.space, 3, &w).unwrap_err(), CryptoError::Decrypt, "wrong epoch");
            let back: Wrap = postcard::from_bytes(&postcard::to_stdvec(&w).unwrap()).unwrap();
            assert_eq!(back, w);
        }
        let dev = DeviceKeys::generate().unwrap();
        let s = seal_to(dev.public().boxk, "link", b"ctx", b"root").unwrap();
        assert_eq!(open_for_device(&dev, &s, "link", b"ctx").unwrap(), b"root");
    }

    #[test]
    fn hybrid_wraps_refuse_tampering_stripping_and_the_wrong_keys() {
        let alice = AccountKeys::generate().unwrap();
        let key = EpochKey::generate(SpaceId::new_v7(1), 0).unwrap();
        let ctx = epoch_ctx(key.space, 0);
        let w = wrap_epoch(&key, &hybrid_of(&alice)).unwrap();
        let Wrap::Hybrid(h) = &w else { panic!("hybrid expected") };
        assert_eq!(postcard::to_stdvec(h).unwrap().len(), 1203, "the documented size");
        let classic = wrap_epoch(&key, &Recipient::classic(alice.box_public())).unwrap();
        let Wrap::Classic(c) = &classic else { panic!("classic expected") };
        assert_eq!(postcard::to_stdvec(c).unwrap().len(), 113, "the documented size");
        let open = |w: &Wrap| unwrap_epoch(&alice, key.space, 0, w);
        let tampers: [fn(&mut HybridSealed); 4] =
            [|h| h.pq_ct[7] ^= 1, |h| h.enc[0] ^= 1, |h| h.ct[0] ^= 1, |h| h.pq_ct.truncate(100)];
        for f in tampers {
            let mut t = h.clone();
            f(&mut t);
            assert!(open(&Wrap::Hybrid(t)).is_err(), "tampered");
        }
        // Stripped to a classic wrap with the same X25519 part: it doesn't open.
        let stripped = Wrap::Classic(Sealed { recipient: h.recipient, enc: h.enc, ct: h.ct.clone() });
        assert!(open(&stripped).is_err());
        // The right X25519 key with another ML-KEM key can't open it.
        let other = AccountKeys::generate().unwrap();
        let mut wrong = alice.holder();
        wrong.pq = other.pq_keys();
        assert!(open_wrap(&wrong, &w, "wrap", &ctx, false).is_err());
        // Once hybrid is required, a classic wrap is refused although it would open.
        let me = alice.holder();
        assert!(open_wrap(&me, &classic, "wrap", &ctx, true).is_err());
        assert!(open_wrap(&me, &classic, "wrap", &ctx, false).is_ok());
        assert!(open_wrap(&me, &w, "wrap", &ctx, true).is_ok());
    }
}
