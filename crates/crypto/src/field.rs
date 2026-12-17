//! Server-side field encryption (design §5.1): a field's value sealed in the server's database, and the keys that
//! seal it kept sealed themselves.
//!
//! ```text
//! sealed value   "tsf" 0x01 ‖ scope code (1) ‖ scope id (16) ‖ generation (4, big-endian) ‖ nonce (24)
//!                ‖ XChaCha20-Poly1305(HKDF(field key, "teisync/v1/field/value"), nonce, pad(value), aad)
//! aad            "teisync/v1/field/value" ‖ key name (37) ‖ space (16) ‖ collection (4) ‖ record (16) ‖ tag (4)
//! pad(value)     length (4) ‖ value ‖ zeros, to a multiple of 32 bytes
//!
//! sealed key     0x01 ‖ nonce (24) ‖ XChaCha20-Poly1305(HKDF(wrapping key, "teisync/v1/field/wrap"), nonce, key, aad)
//! aad            "teisync/v1/field/wrap" ‖ key name (37)
//! ```
//!
//! Each seal draws a random 192-bit nonce, so one key can seal any number of values. The associated data binds a
//! value to its place: moved to another tenant, space, record or field, it doesn't open. The key's name is in the
//! clear, so a reader knows which key to fetch, and whether it was destroyed, without trying any.
//!
//! This protects the server's storage, not the data from the server: the server holds the keys while it runs.

use teisync_foundation::{CollectionId, FieldKeyName, FieldKeyScope, FieldTag, RecordId, SpaceId, TenantId};

use crate::CryptoError;
use crate::prim::{Secret32, derive, open, random, seal};

/// What a sealed value starts with: a mark and the format's version.
const MAGIC: [u8; 4] = *b"tsf\x01";
/// The mark, scope code, scope id and generation.
const HEAD: usize = 4 + 1 + 16 + 4;
const NONCE: usize = 24;
const TAG: usize = 16;
/// Values are padded to a multiple of this, so a short one's length shows little.
const BLOCK: usize = 32;
const WRAP_VERSION: u8 = 1;
/// A sealed key's size.
pub const SEALED_KEY_BYTES: usize = 1 + NONCE + 32 + TAG;

/// Where a value lives; it opens nowhere else.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FieldPlace {
    /// The tenant.
    pub tenant: TenantId,
    /// The space.
    pub space: SpaceId,
    /// The collection.
    pub coll: CollectionId,
    /// The record.
    pub rec: RecordId,
    /// The field.
    pub tag: FieldTag,
}

/// A field key: seals the values of one scope. Zeroised on drop; never printed.
pub struct FieldKey {
    name: FieldKeyName,
    value: Secret32,
}

impl std::fmt::Debug for FieldKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FieldKey").field("name", &self.name).finish_non_exhaustive()
    }
}

impl FieldKey {
    /// The key `name`, from its secret.
    pub fn new(name: FieldKeyName, secret: &Secret32) -> Self {
        Self { name, value: derive(secret.expose(), "field/value", b"") }
    }

    /// Its name.
    pub const fn name(&self) -> &FieldKeyName {
        &self.name
    }

    /// Seals an encoded value for `place`, in the key's tenant.
    pub fn seal(&self, place: &FieldPlace, value: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = random::<NONCE>()?;
        let ct = seal(&self.value, &nonce, &value_aad(&self.name, place), &pad(value)?)?;
        let (code, id) = self.name.scope.to_parts();
        let mut out = Vec::with_capacity(HEAD + NONCE + ct.len());
        out.extend_from_slice(&MAGIC);
        out.push(code);
        out.extend_from_slice(&id);
        out.extend_from_slice(&self.name.generation.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Opens a value [`FieldKey::seal`] sealed for the same place. `Decrypt` for another key or place, or any change.
    pub fn open(&self, place: &FieldPlace, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if sealed_by(place.tenant, sealed) != Some(self.name) {
            return Err(CryptoError::Decrypt);
        }
        let (nonce, ct) =
            sealed[HEAD..].split_first_chunk::<NONCE>().ok_or(CryptoError::Malformed("sealed field value"))?;
        unpad(open(&self.value, nonce, &value_aad(&self.name, place), ct)?)
    }
}

/// The key that sealed `bytes`; `None` when they aren't a sealed value.
pub fn sealed_by(tenant: TenantId, bytes: &[u8]) -> Option<FieldKeyName> {
    if bytes.len() < HEAD + NONCE + BLOCK + TAG {
        return None;
    }
    let (code, rest) = bytes.strip_prefix(&MAGIC)?.split_first()?;
    let (id, rest) = rest.split_first_chunk::<16>()?;
    let generation = u32::from_be_bytes(*rest.first_chunk::<4>()?);
    Some(FieldKeyName { tenant, scope: FieldKeyScope::from_parts(*code, *id)?, generation })
}

/// Whether encoded data may hold a sealed value somewhere: it holds the mark one starts with.
pub fn may_hold_sealed(bytes: &[u8]) -> bool {
    bytes.windows(MAGIC.len()).any(|w| w == MAGIC)
}

/// Seals `key`, the secret of the field key `name`, under a wrapping key.
pub fn wrap_key(wrapping: &Secret32, name: &FieldKeyName, key: &Secret32) -> Result<Vec<u8>, CryptoError> {
    let nonce = random::<NONCE>()?;
    let ct = seal(&derive(wrapping.expose(), "field/wrap", b""), &nonce, &wrap_aad(name), key.expose())?;
    Ok([&[WRAP_VERSION][..], &nonce, &ct].concat())
}

/// Opens what [`wrap_key`] sealed for the same name. `Decrypt` for another wrapping key or name, or any change.
pub fn unwrap_key(wrapping: &Secret32, name: &FieldKeyName, sealed: &[u8]) -> Result<Secret32, CryptoError> {
    let malformed = CryptoError::Malformed("sealed field key");
    if sealed.len() != SEALED_KEY_BYTES || sealed[0] != WRAP_VERSION {
        return Err(malformed);
    }
    let (nonce, ct) = sealed[1..].split_first_chunk::<NONCE>().ok_or(malformed.clone())?;
    let key = zeroize::Zeroizing::new(open(&derive(wrapping.expose(), "field/wrap", b""), nonce, &wrap_aad(name), ct)?);
    <[u8; 32]>::try_from(key.as_slice()).map(Secret32::from_bytes).map_err(|_| malformed)
}

fn value_aad(name: &FieldKeyName, p: &FieldPlace) -> Vec<u8> {
    [
        b"teisync/v1/field/value".as_slice(),
        &name.to_bytes(),
        p.space.as_bytes(),
        &p.coll.0.to_be_bytes(),
        p.rec.as_bytes(),
        &p.tag.0.to_be_bytes(),
    ]
    .concat()
}

fn wrap_aad(name: &FieldKeyName) -> Vec<u8> {
    [b"teisync/v1/field/wrap".as_slice(), &name.to_bytes()].concat()
}

fn pad(value: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
    let len = u32::try_from(value.len()).map_err(|_| CryptoError::Malformed("field value"))?;
    let size = (value.len() + 4).div_ceil(BLOCK) * BLOCK;
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    out.resize(size, 0);
    Ok(out)
}

fn unpad(mut padded: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    let bad = CryptoError::Malformed("field value padding");
    let len = u32::from_be_bytes(*padded.first_chunk::<4>().ok_or(bad.clone())?) as usize;
    if padded.len() - 4 < len {
        return Err(bad);
    }
    padded.drain(..4);
    padded.truncate(len);
    Ok(padded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(scope: FieldKeyScope) -> FieldKeyName {
        FieldKeyName { tenant: TenantId::from_bytes([1; 16]), scope, generation: 1 }
    }

    fn place() -> FieldPlace {
        FieldPlace {
            tenant: TenantId::from_bytes([1; 16]),
            space: SpaceId::from_bytes([2; 16]),
            coll: CollectionId(3),
            rec: RecordId::from_bytes([4; 16]),
            tag: FieldTag(5),
        }
    }

    #[test]
    fn a_value_opens_only_in_its_place() {
        let n = name(FieldKeyScope::Subject([9; 16]));
        let key = FieldKey::new(n, &Secret32::from_bytes([7; 32]));
        let p = place();
        let sealed = key.seal(&p, b"1990-04-01").unwrap();
        assert_eq!(key.open(&p, &sealed).unwrap(), b"1990-04-01");
        assert_eq!(sealed_by(p.tenant, &sealed), Some(n), "the key is named in clear");
        assert_ne!(sealed, key.seal(&p, b"1990-04-01").unwrap(), "a fresh nonce each time");
        assert!(!sealed.windows(4).any(|w| w == b"1990"));
        assert!(may_hold_sealed(&[b"before", &sealed[..]].concat()) && !may_hold_sealed(b"before ts"));

        let elsewhere = [
            FieldPlace { tenant: TenantId::from_bytes([0; 16]), ..p },
            FieldPlace { space: SpaceId::from_bytes([0; 16]), ..p },
            FieldPlace { coll: CollectionId(4), ..p },
            FieldPlace { rec: RecordId::from_bytes([0; 16]), ..p },
            FieldPlace { tag: FieldTag(6), ..p },
        ];
        for other in elsewhere {
            assert_eq!(key.open(&other, &sealed), Err(CryptoError::Decrypt), "{other:?}");
        }
        let wrong = FieldKey::new(n, &Secret32::from_bytes([8; 32]));
        assert_eq!(wrong.open(&p, &sealed), Err(CryptoError::Decrypt));
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(key.open(&p, &bad).is_err(), "byte {i} changed");
        }
        assert!(key.open(&p, &sealed[..sealed.len() - 1]).is_err(), "cut short");
    }

    #[test]
    fn plain_bytes_are_not_taken_for_sealed_ones() {
        let t = TenantId::from_bytes([1; 16]);
        for plain in [&b""[..], b"tsf\x01", &[0; 200], b"tsf\x01short value"] {
            assert_eq!(sealed_by(t, plain), None);
        }
        let mut unknown =
            FieldKey::new(name(FieldKeyScope::Check), &Secret32::from_bytes([7; 32])).seal(&place(), b"x").unwrap();
        unknown[4] = 200;
        assert_eq!(sealed_by(t, &unknown), None, "a scope this version doesn't know");
    }

    #[test]
    fn lengths_are_padded() {
        let key = FieldKey::new(name(FieldKeyScope::Check), &Secret32::from_bytes([7; 32]));
        let size = |n: usize| key.seal(&place(), &vec![1; n]).unwrap().len();
        assert_eq!(size(0), size(28));
        assert_eq!(size(29), size(28) + 32);
        for n in [0, 1, 28, 29, 60, 61, 1000] {
            let sealed = key.seal(&place(), &vec![1; n]).unwrap();
            assert_eq!(key.open(&place(), &sealed).unwrap(), vec![1; n], "{n}");
        }
    }

    #[test]
    fn a_wrapped_key_opens_under_its_name_only() {
        let (master, key) = (Secret32::from_bytes([1; 32]), Secret32::from_bytes([2; 32]));
        let n = name(FieldKeyScope::Space(SpaceId::from_bytes([3; 16])));
        let sealed = wrap_key(&master, &n, &key).unwrap();
        assert_eq!(sealed.len(), SEALED_KEY_BYTES);
        assert_eq!(unwrap_key(&master, &n, &sealed).unwrap(), key);
        assert_eq!(unwrap_key(&Secret32::from_bytes([9; 32]), &n, &sealed), Err(CryptoError::Decrypt));
        let other = FieldKeyName { generation: 2, ..n };
        assert_eq!(unwrap_key(&master, &other, &sealed), Err(CryptoError::Decrypt), "a key filed under another name");
        assert!(unwrap_key(&master, &n, &sealed[1..]).is_err());
        assert!(unwrap_key(&master, &n, &[]).is_err());
    }

    /// The stored formats, fixed: a value and a key sealed by this format's first build must keep opening.
    #[test]
    fn known_answers() {
        let n = name(FieldKeyScope::Subject([9; 16]));
        let key = FieldKey::new(n, &Secret32::from_bytes([7; 32]));
        let value = unhex(KNOWN_VALUE);
        assert_eq!(key.open(&place(), &value).unwrap(), b"1990-04-01");
        let wrapped = unhex(KNOWN_KEY);
        assert_eq!(unwrap_key(&Secret32::from_bytes([1; 32]), &n, &wrapped).unwrap(), Secret32::from_bytes([7; 32]));
    }

    const KNOWN_VALUE: &str = "74736601020909090909090909090909090909090900000001b88d6df42a480bfd66faaff17387b7e066a372a88726d3\
         901847401f7aaee98f595f8a4c558ce0ee164c0c0c2278e2587d07a60b8804f8a8abd4687b5ebd4671aaf988a1c15af4\
         1f";
    const KNOWN_KEY: &str = "014a79ce2812babb6c901a588b6393aff366e3275758940974556524e35a9de34ff5fe8789f4701044b493994436e3cb\
         8fbd3acb223440c2012befba5eb8de7b3da81ec1668cc43540";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }
}
