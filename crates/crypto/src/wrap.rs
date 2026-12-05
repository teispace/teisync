//! Wrapping keys to an account or device with HPKE (RFC 9180, base mode, X25519 + HKDF-SHA256 +
//! ChaCha20-Poly1305). Phase 1 delivers epoch keys to members this way (design §7.3); MLS can replace the
//! delivery later without touching data.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};
use teisync_foundation::SpaceId;

use crate::CryptoError;
use crate::keys::{AccountKeys, BoxKem, BoxKeys, BoxPublic, BoxSecret, DeviceKeys, EpochKey};
use crate::prim::Secret32;

type Encapped = <BoxKem as hpke::Kem>::EncappedKey;

/// A secret sealed to one recipient's box key.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Sealed {
    /// The recipient's box public key (so the recipient finds its wraps).
    pub recipient: BoxPublic,
    /// The HPKE encapsulated key.
    pub enc: [u8; 32],
    /// The ciphertext.
    pub ct: Vec<u8>,
}

fn info(purpose: &str, ctx: &[u8]) -> Vec<u8> {
    [b"teisync/v1/".as_slice(), purpose.as_bytes(), ctx].concat()
}

/// Seals `secret` to `recipient` for `purpose` and context `ctx` (both bound into the encryption).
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

/// Opens a secret sealed to this account.
pub fn open_for_account(keys: &AccountKeys, s: &Sealed, purpose: &str, ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    open_with(keys.box_secret(), s, purpose, ctx)
}

/// Opens a secret sealed to this device (device links).
pub fn open_for_device(keys: &DeviceKeys, s: &Sealed, purpose: &str, ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    open_with(keys.box_secret(), s, purpose, ctx)
}

fn epoch_ctx(space: SpaceId, epoch: u32) -> Vec<u8> {
    [space.as_bytes().as_slice(), &epoch.to_be_bytes()].concat()
}

/// Wraps an epoch key to a member account.
pub fn wrap_epoch(key: &EpochKey, member: BoxPublic) -> Result<Sealed, CryptoError> {
    seal_to(member, "wrap", &epoch_ctx(key.space, key.epoch), key.secret().expose())
}

/// Unwraps an epoch key sealed to this account.
pub fn unwrap_epoch(keys: &AccountKeys, space: SpaceId, epoch: u32, s: &Sealed) -> Result<EpochKey, CryptoError> {
    epoch_from(&open_for_account(keys, s, "wrap", &epoch_ctx(space, epoch))?, space, epoch)
}

/// Unwraps an epoch key sealed to one of the account's random box keys.
pub fn unwrap_epoch_box(keys: &BoxKeys, space: SpaceId, epoch: u32, s: &Sealed) -> Result<EpochKey, CryptoError> {
    epoch_from(&open_with(keys.secret(), s, "wrap", &epoch_ctx(space, epoch))?, space, epoch)
}

fn epoch_from(b: &[u8], space: SpaceId, epoch: u32) -> Result<EpochKey, CryptoError> {
    let arr = <[u8; 32]>::try_from(b).map_err(|_| CryptoError::Malformed("epoch key"))?;
    Ok(EpochKey::from_bytes(space, epoch, Secret32::from_bytes(arr)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_unwrap_and_context_binding() {
        let alice = AccountKeys::generate().unwrap();
        let bob = AccountKeys::generate().unwrap();
        let key = EpochKey::generate(SpaceId::new_v7(1), 2).unwrap();
        let w = wrap_epoch(&key, alice.box_public()).unwrap();
        let got = unwrap_epoch(&alice, key.space, 2, &w).unwrap();
        assert_eq!(got.secret(), key.secret());
        assert_eq!(unwrap_epoch(&bob, key.space, 2, &w).unwrap_err(), CryptoError::Decrypt);
        assert_eq!(unwrap_epoch(&alice, key.space, 3, &w).unwrap_err(), CryptoError::Decrypt);
        let dev = DeviceKeys::generate().unwrap();
        let s = seal_to(dev.public().boxk, "link", b"ctx", b"root").unwrap();
        assert_eq!(open_for_device(&dev, &s, "link", b"ctx").unwrap(), b"root");
    }
}
