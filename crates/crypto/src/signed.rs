//! Signed records (design §7.8): the device that creates a record of a `signed = true` collection signs what the
//! create wrote, and the signature travels in the record itself, so it outlives compaction and a move to another
//! space.
//!
//! ```text
//! body      = postcard { collection u32, record (16), signed_ms u64, fields [(tag u32, value bytes)] }
//!             (fields sorted by tag, each tag once; a value is its canonical encoding, protobuf ValueMsg)
//! sig       = Ed25519(device signing key, "teisync/v1/sig/signed-record" ‖ 0 ‖ body)
//! bundle    = "tsr" 0x01 ‖ postcard { body bytes, device certificate bytes, sig }
//! ```
//!
//! The space is not signed, so a record keeps its signature when it moves. The device certificate in the bundle
//! (signed by the account identity) names who signed: anyone holding the bundle checks it with no key and no
//! network. Whether that identity is the business or person the app expects is the app's check (an account card it
//! trusts).

use serde::{Deserialize, Serialize};
use teisync_foundation::{DeviceId, RecordId};

use crate::CryptoError;
use crate::keys::{DeviceCert, DeviceKeys, SignPublic, sig_serde, verify};

/// The first bytes of a bundle: format 1.
pub const MAGIC: [u8; 4] = *b"tsr\x01";

/// The signature's purpose (`teisync/v1/sig/signed-record`).
const PURPOSE: &str = "signed-record";

#[derive(Serialize, Deserialize)]
struct Body {
    collection: u32,
    record: RecordId,
    signed_ms: u64,
    fields: Vec<(u32, Vec<u8>)>,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    body: Vec<u8>,
    cert: Vec<u8>,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// A record's signature: what was signed, by which device, and the device's certificate.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RecordSignature {
    /// The record's collection.
    pub collection: u32,
    /// The record.
    pub record: RecordId,
    /// When the device signed (its create's time, Unix ms).
    pub signed_ms: u64,
    /// The signed fields: tag and canonical value encoding, sorted by tag.
    pub fields: Vec<(u32, Vec<u8>)>,
    /// The signing device's certificate.
    pub cert: DeviceCert,
    body: Vec<u8>,
    sig: [u8; 64],
}

/// Who signed a record, from a certificate and signature that verify.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signer {
    /// The device.
    pub device: DeviceId,
    /// The device's signing key.
    pub device_key: SignPublic,
    /// The account identity that certified the device.
    pub identity: SignPublic,
}

impl RecordSignature {
    /// Signs `fields` (tag and canonical value encoding; sorted here, a tag given twice keeps its first value) of
    /// `record` with `device`, whose certificate is `cert`. Fails with [`CryptoError::Malformed`] when `cert` doesn't
    /// verify or certifies another key.
    pub fn sign(
        device: &DeviceKeys,
        cert: &DeviceCert,
        collection: u32,
        record: RecordId,
        signed_ms: u64,
        mut fields: Vec<(u32, Vec<u8>)>,
    ) -> Result<Self, CryptoError> {
        let (_, public) = cert.verify().map_err(|_| CryptoError::Malformed("device certificate"))?;
        if public.sign != device.sign_public() {
            return Err(CryptoError::Malformed("a certificate of another device"));
        }
        fields.sort_by_key(|f| f.0);
        fields.dedup_by_key(|f| f.0);
        let body = Body { collection, record, signed_ms, fields };
        let bytes = postcard::to_stdvec(&body).map_err(|_| CryptoError::Malformed("signed record"))?;
        let sig = device.sign(PURPOSE, &bytes);
        Ok(Self { collection, record, signed_ms, fields: body.fields, cert: cert.clone(), body: bytes, sig })
    }

    /// The bundle: [`MAGIC`] and postcard.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let wire = Wire { body: self.body.clone(), cert: self.cert.to_bytes()?, sig: self.sig };
        let mut out = MAGIC.to_vec();
        out.extend(postcard::to_stdvec(&wire).map_err(|_| CryptoError::Malformed("signed record"))?);
        Ok(out)
    }

    /// Reads [`RecordSignature::to_bytes`] (check it with [`RecordSignature::verify`]).
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let bad = || CryptoError::Malformed("signed record");
        let rest = b.strip_prefix(MAGIC.as_slice()).ok_or_else(bad)?;
        let (wire, tail): (Wire, _) = postcard::take_from_bytes(rest).map_err(|_| bad())?;
        let (body, left): (Body, _) = postcard::take_from_bytes(&wire.body).map_err(|_| bad())?;
        if !tail.is_empty() || !left.is_empty() || !body.fields.windows(2).all(|w| w[0].0 < w[1].0) {
            return Err(bad());
        }
        Ok(Self {
            collection: body.collection,
            record: body.record,
            signed_ms: body.signed_ms,
            fields: body.fields,
            cert: DeviceCert::from_bytes(&wire.cert)?,
            body: wire.body,
            sig: wire.sig,
        })
    }

    /// Checks the certificate and the signature, and returns who signed. It says nothing of the record as it is
    /// now: compare [`RecordSignature::fields`] with it.
    pub fn verify(&self) -> Result<Signer, CryptoError> {
        let (device, public) = self.cert.verify()?;
        verify(&public.sign, PURPOSE, &self.body, &self.sig)?;
        Ok(Signer { device, device_key: public.sign, identity: self.cert.account })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::keys::AccountKeys;
    use crate::prim::Secret32;

    fn hex(b: &[u8]) -> String {
        use std::fmt::Write as _;
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
    }

    fn keys() -> (AccountKeys, DeviceKeys, DeviceCert, DeviceId) {
        let account = AccountKeys::from_root(Secret32::from_bytes([1; 32]));
        let device = DeviceKeys::from_seeds(Secret32::from_bytes([2; 32]), Secret32::from_bytes([3; 32]));
        let id = DeviceId::from_bytes([4; 16]);
        let cert = account.certify(id, &device.public(), 1_700_000_000_000);
        (account, device, cert, id)
    }

    fn signed() -> RecordSignature {
        let (_, device, cert, _) = keys();
        let record = RecordId::from_bytes([5; 16]);
        let fields = vec![(2, b"\x2a\x02hi".to_vec()), (1, b"\x10\x07".to_vec()), (2, b"later".to_vec())];
        RecordSignature::sign(&device, &cert, 7, record, 1_700_000_000_123, fields).unwrap()
    }

    #[test]
    fn a_signature_verifies_names_its_signer_and_round_trips() {
        let (account, device, _, id) = keys();
        let s = signed();
        assert_eq!(s.fields, vec![(1, b"\x10\x07".to_vec()), (2, b"\x2a\x02hi".to_vec())], "sorted, first kept");
        let back = RecordSignature::from_bytes(&s.to_bytes().unwrap()).unwrap();
        assert_eq!(back, s);
        let who = back.verify().unwrap();
        assert_eq!(who, Signer { device: id, device_key: device.sign_public(), identity: account.identity_public() });
        // Test vector: the signed body and its signature under the fixed seeds above.
        assert_eq!(hex(&s.body), "0705050505050505050505050505050505fbd095ffbc31020102100702042a026869");
        assert_eq!(
            hex(&s.sig),
            "60ca1cba5e657eb41238d3be4c9671010f3b9b25010a3d1b26cea1c1763ce1d36c5c976b830db105e803dc1bea484d2387878c3541f7cff0e4911c13439d480e"
        );
    }

    #[test]
    fn tampering_fails() {
        let s = signed();
        let bytes = s.to_bytes().unwrap();
        // Any flipped byte of the body or signature fails to read or to verify.
        for i in MAGIC.len()..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 1;
            if let Ok(t) = RecordSignature::from_bytes(&b) {
                assert!(t.verify().is_err() || t == s, "byte {i}");
            }
        }
        assert!(RecordSignature::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(RecordSignature::from_bytes(&longer).is_err());
        assert!(RecordSignature::from_bytes(b"tsr\x02").is_err());
    }

    #[test]
    fn a_device_signs_only_with_its_own_certificate() {
        let (account, _, cert, id) = keys();
        let other = DeviceKeys::generate().unwrap();
        let r = RecordId::from_bytes([5; 16]);
        assert!(RecordSignature::sign(&other, &cert, 1, r, 1, vec![]).is_err());
        let own = account.certify(id, &other.public(), 1);
        assert!(RecordSignature::sign(&other, &own, 1, r, 1, vec![]).unwrap().verify().is_ok());
    }
}
