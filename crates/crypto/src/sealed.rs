//! The sealed change (design §7.2, §14.1): how a private space's change set travels and is stored.
//!
//! ```text
//! header (cleartext, authenticated): v, suite, space, epoch, change_id, device, device_seq, hlc,
//!        blinded collection, prev_hash (per-device chain), exposed metadata, size_class, ext
//! nonce 24 B (random)
//! ciphertext = XChaCha20-Poly1305(change subkey, nonce, pad(body), aad = "teisync/v1/change" ‖ header)
//! sig = Ed25519(device key, "teisync/v1/sig/change" ‖ 0 ‖ header ‖ nonce ‖ ciphertext)
//! ```
//!
//! The server checks the signature with the device's certified public key and orders the ciphertext without
//! any space key. Padding to size classes hides exact sizes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use teisync_foundation::{ChangeId, DeviceId, Hlc, SpaceId};

use crate::CryptoError;
use crate::keys::{DeviceKeys, EpochKey, SignPublic, sig_serde, tagged};
use crate::prim::{open, random, seal, sha256};

/// Envelope format version.
pub const VERSION: u8 = 1;
/// XChaCha20-Poly1305 + Ed25519 + HKDF-SHA256.
pub const SUITE_1: u8 = 1;

/// The cleartext, authenticated part of a sealed change.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SealedHeader {
    /// Format version.
    pub v: u8,
    /// Cipher suite.
    pub suite: u8,
    /// The space.
    pub space: SpaceId,
    /// The key epoch.
    pub epoch: u32,
    /// The change id (random; dedupe).
    pub change_id: ChangeId,
    /// The writing device.
    pub device: DeviceId,
    /// The device's count in this space.
    pub device_seq: u64,
    /// The change's clock stamp, so the server can check drift and order without the body.
    pub hlc: Hlc,
    /// The collection, blinded with the epoch key ([`EpochKey::blind`]).
    pub collection: [u8; 16],
    /// The previous sealed change's [`SealedChange::chain_hash`] from this device in this space (zeros first).
    pub prev_hash: [u8; 32],
    /// Metadata the schema opted to expose to the server (listed in the privacy manifest), by field tag.
    pub exposed: BTreeMap<u32, Vec<u8>>,
    /// The padded size class: the plaintext was padded to `2^size_class` bytes (or a 64 KiB multiple above that).
    pub size_class: u8,
    /// Extensions (first use: message franking). Authenticated; unknown ones are kept.
    pub ext: BTreeMap<u32, Vec<u8>>,
}

impl SealedHeader {
    fn bytes(&self) -> Result<Vec<u8>, CryptoError> {
        postcard::to_stdvec(self).map_err(|_| CryptoError::Malformed("header"))
    }
}

/// A sealed change set.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SealedChange {
    /// The authenticated header.
    pub header: SealedHeader,
    /// The AEAD nonce.
    pub nonce: [u8; 24],
    /// The padded, encrypted body.
    pub ciphertext: Vec<u8>,
    /// The device's signature.
    #[serde(with = "sig_serde")]
    pub sig: [u8; 64],
    /// What the server stamped on the change when it accepted it, by key (1: the message franking tag,
    /// [`crate::franking`]). Neither signed nor encrypted: a server's word, checked by whoever holds its secret.
    /// Not part of this struct's serde form; the wire carries it beside the change.
    #[serde(skip)]
    pub stamps: BTreeMap<u32, Vec<u8>>,
}

/// What a writer passes to seal a change.
#[derive(Clone, Debug)]
pub struct SealInput<'a> {
    /// The change id.
    pub change_id: ChangeId,
    /// This device.
    pub device: DeviceId,
    /// The device's count in this space.
    pub device_seq: u64,
    /// The change's clock stamp.
    pub hlc: Hlc,
    /// The collection's name (blinded in the header).
    pub collection: &'a str,
    /// This device's previous chain hash in the space.
    pub prev_hash: [u8; 32],
    /// Exposed metadata, by field tag.
    pub exposed: BTreeMap<u32, Vec<u8>>,
    /// The header's extension slot (authenticated, in the clear): what the server must see without the body,
    /// such as the change's series index.
    pub ext: BTreeMap<u32, Vec<u8>>,
    /// The encoded (and compressed) change set body.
    pub body: &'a [u8],
}

const BIG: usize = 64 * 1024;

/// Pads to a size class: powers of two from 256 bytes up to 64 KiB, then 64 KiB multiples.
fn pad(body: &[u8]) -> (Vec<u8>, u8) {
    let need = body.len() + 4;
    let (size, class) = if need <= BIG {
        let size = need.next_power_of_two().max(256);
        (size, size.trailing_zeros() as u8)
    } else {
        (need.div_ceil(BIG) * BIG, 17)
    };
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out.resize(size, 0);
    (out, class)
}

fn unpad(p: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let len = p
        .get(..4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
        .ok_or(CryptoError::Malformed("padding"))?;
    p.get(4..4 + len).map(<[u8]>::to_vec).ok_or(CryptoError::Malformed("padding"))
}

fn signed_bytes(header: &[u8], nonce: &[u8; 24], ct: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(header.len() + 24 + ct.len());
    m.extend_from_slice(header);
    m.extend_from_slice(nonce);
    m.extend_from_slice(ct);
    tagged("change", &m)
}

fn aad(header: &[u8]) -> Vec<u8> {
    [b"teisync/v1/change".as_slice(), header].concat()
}

impl SealedChange {
    /// Seals a change body with the space's epoch key and signs it with the device key.
    pub fn seal(key: &EpochKey, device: &DeviceKeys, input: &SealInput<'_>) -> Result<Self, CryptoError> {
        let (padded, size_class) = pad(input.body);
        let header = SealedHeader {
            v: VERSION,
            suite: SUITE_1,
            space: key.space,
            epoch: key.epoch,
            change_id: input.change_id,
            device: input.device,
            device_seq: input.device_seq,
            hlc: input.hlc,
            collection: key.blind(input.collection),
            prev_hash: input.prev_hash,
            exposed: input.exposed.clone(),
            size_class,
            ext: input.ext.clone(),
        };
        let hb = header.bytes()?;
        let nonce = random::<24>()?;
        let ciphertext = seal(&key.subkey("change"), &nonce, &aad(&hb), &padded)?;
        let sig = device.sign_raw(&signed_bytes(&hb, &nonce, &ciphertext));
        Ok(Self { header, nonce, ciphertext, sig, stamps: BTreeMap::new() })
    }

    /// Checks the device signature (what the server does, without any space key).
    pub fn verify(&self, device: &SignPublic) -> Result<(), CryptoError> {
        if self.header.v != VERSION || self.header.suite != SUITE_1 {
            return Err(CryptoError::Malformed("version or suite"));
        }
        device.verify(&signed_bytes(&self.header.bytes()?, &self.nonce, &self.ciphertext), &self.sig)
    }

    /// Verifies and decrypts: returns the change set body.
    pub fn open(&self, key: &EpochKey, device: &SignPublic) -> Result<Vec<u8>, CryptoError> {
        if key.space != self.header.space || key.epoch != self.header.epoch {
            return Err(CryptoError::Decrypt);
        }
        self.verify(device)?;
        let padded = open(&key.subkey("change"), &self.nonce, &aad(&self.header.bytes()?), &self.ciphertext)?;
        unpad(&padded)
    }

    /// This change's link in its device's chain: the next change from the device carries it as `prev_hash`.
    /// A server that drops or reorders a device's changes breaks the chain, which members detect.
    pub fn chain_hash(&self) -> [u8; 32] {
        sha256(&[b"teisync/v1/chain", &self.sig])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(body: &[u8]) -> SealInput<'_> {
        SealInput {
            change_id: ChangeId::new_random(),
            device: DeviceId::new_random(),
            device_seq: 1,
            hlc: Hlc::from_u64(1 << 20),
            collection: "note",
            prev_hash: [0; 32],
            exposed: BTreeMap::new(),
            ext: BTreeMap::new(),
            body,
        }
    }

    #[test]
    fn seal_open_and_tamper() {
        let key = EpochKey::generate(SpaceId::new_v7(1), 3).unwrap();
        let dev = DeviceKeys::generate().unwrap();
        let s = SealedChange::seal(&key, &dev, &input(b"hello note")).unwrap();
        assert_eq!(s.ciphertext.len(), 256 + 16);
        assert_eq!(s.header.size_class, 8);
        s.verify(&dev.public().sign).unwrap();
        assert_eq!(s.open(&key, &dev.public().sign).unwrap(), b"hello note");

        let mut t = s.clone();
        t.ciphertext[0] ^= 1;
        assert_eq!(t.verify(&dev.public().sign), Err(CryptoError::Signature));
        let mut h = s.clone();
        h.header.device_seq = 9;
        assert_eq!(h.verify(&dev.public().sign), Err(CryptoError::Signature));
        let other = EpochKey::generate(key.space, 3).unwrap();
        assert_eq!(s.open(&other, &dev.public().sign), Err(CryptoError::Decrypt));
        let wrong_dev = DeviceKeys::generate().unwrap();
        assert_eq!(s.verify(&wrong_dev.public().sign), Err(CryptoError::Signature));
    }

    #[test]
    fn padding_classes() {
        assert_eq!(pad(&[0; 252]).0.len(), 256);
        assert_eq!(pad(&[0; 253]).0.len(), 512);
        assert_eq!(pad(&vec![0; 70_000]).0.len(), 2 * BIG);
        let (p, _) = pad(b"abc");
        assert_eq!(unpad(&p).unwrap(), b"abc");
        let big = vec![7u8; 200_000];
        assert_eq!(unpad(&pad(&big).0).unwrap(), big);
    }

    #[test]
    fn chain_links() {
        let key = EpochKey::generate(SpaceId::new_v7(1), 1).unwrap();
        let dev = DeviceKeys::generate().unwrap();
        let a = SealedChange::seal(&key, &dev, &input(b"a")).unwrap();
        let mut i = input(b"b");
        i.prev_hash = a.chain_hash();
        let b = SealedChange::seal(&key, &dev, &i).unwrap();
        assert_eq!(b.header.prev_hash, a.chain_hash());
        assert_ne!(a.chain_hash(), b.chain_hash());
    }
}
