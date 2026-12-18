//! A child space's epoch key, wrapped once for every member of its parent (design §7.1, §7.3).
//!
//! Members of a parent space are members of its children ([`crate::membership::Action::Attach`]). Wrapping a child's
//! epoch key to each of them would cost a wrap per member per child on every change, so it is sealed once, under a
//! key derived from the parent's epoch key: whoever holds the parent's epoch opens every child under it. An account
//! that joins a family opens every family bike with the one key wrap that brought it in.
//!
//! Sealing: `XChaCha20-Poly1305(HKDF(EK_parent, "teisync/v1/child"), nonce, EK_child)`, with the child, its epoch, the
//! parent and the parent's epoch as associated data, all signed by the member that made it. The signature matters:
//! every member of the parent could make a well-formed wrap, and a receiver takes one only from an account that may
//! hand out the epoch (an admin of the child, or who started the epoch).
//!
//! It is symmetric, so it is as strong against a quantum computer as the wrap that brought the parent's key.

use serde::{Deserialize, Serialize};
use teisync_foundation::SpaceId;

use crate::CryptoError;
use crate::keys::{AccountKeys, EpochKey, SignPublic, sig_serde, verify};
use crate::prim::{Secret32, open, random, seal};

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct Body {
    space: SpaceId,
    epoch: u32,
    parent: SpaceId,
    parent_epoch: u32,
    nonce: [u8; 24],
    key: Vec<u8>,
    author: SignPublic,
}

/// A child space's epoch key, sealed under its parent's epoch key and signed.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ChildWrap {
    body: Body,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

fn aad(space: SpaceId, epoch: u32, parent: SpaceId, parent_epoch: u32) -> Vec<u8> {
    [
        b"teisync/v1/child".as_slice(),
        space.as_bytes(),
        &epoch.to_be_bytes(),
        parent.as_bytes(),
        &parent_epoch.to_be_bytes(),
    ]
    .concat()
}

impl ChildWrap {
    /// Seals `key` (the child's) under `parent` (the parent's epoch key), signed by `author`.
    pub fn new(author: &AccountKeys, key: &EpochKey, parent: &EpochKey) -> Result<Self, CryptoError> {
        let nonce = random::<24>()?;
        let aad = aad(key.space, key.epoch, parent.space, parent.epoch);
        let body = Body {
            space: key.space,
            epoch: key.epoch,
            parent: parent.space,
            parent_epoch: parent.epoch,
            nonce,
            key: seal(&parent.subkey("child"), &nonce, &aad, key.secret().expose())?,
            author: author.identity_public(),
        };
        let bytes = postcard::to_stdvec(&body).map_err(|_| CryptoError::Malformed("child wrap"))?;
        Ok(Self { sig: author.sign("child-wrap", &bytes), body })
    }

    /// Checks the author's signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        let bytes = postcard::to_stdvec(&self.body).map_err(|_| CryptoError::Malformed("child wrap"))?;
        verify(&self.body.author, "child-wrap", &bytes, &self.sig)
    }

    /// Checks the signature and opens the key with the parent's epoch key.
    pub fn open(&self, parent: &EpochKey) -> Result<EpochKey, CryptoError> {
        self.verify()?;
        let b = &self.body;
        if (parent.space, parent.epoch) != (b.parent, b.parent_epoch) {
            return Err(CryptoError::Decrypt);
        }
        let aad = aad(b.space, b.epoch, b.parent, b.parent_epoch);
        let plain = zeroize::Zeroizing::new(open(&parent.subkey("child"), &b.nonce, &aad, &b.key)?);
        let key = <[u8; 32]>::try_from(plain.as_slice()).map_err(|_| CryptoError::Malformed("epoch key"))?;
        Ok(EpochKey::from_bytes(b.space, b.epoch, Secret32::from_bytes(key)))
    }

    /// The child space.
    pub fn space(&self) -> SpaceId {
        self.body.space
    }

    /// The child's epoch.
    pub fn epoch(&self) -> u32 {
        self.body.epoch
    }

    /// The parent space and the epoch of it the key is sealed under.
    pub fn parent(&self) -> (SpaceId, u32) {
        (self.body.parent, self.body.parent_epoch)
    }

    /// Who sealed it.
    pub fn author(&self) -> SignPublic {
        self.body.author
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::delivery::KeyPayload;

    #[test]
    fn only_the_parents_epoch_key_opens_it_and_nothing_in_it_can_change() {
        let alice = AccountKeys::generate().unwrap();
        let (child, family) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let key = EpochKey::generate(child, 3).unwrap();
        let parent = EpochKey::generate(family, 7).unwrap();
        let w = ChildWrap::new(&alice, &key, &parent).unwrap();
        assert_eq!((w.space(), w.epoch(), w.parent(), w.author()), (child, 3, (family, 7), alice.identity_public()));
        let opened = w.open(&parent).unwrap();
        assert_eq!((opened.space, opened.epoch, opened.secret()), (child, 3, key.secret()));

        // Another epoch of the parent, another space with the same key bytes, and another key.
        let bytes = || parent.secret().clone();
        assert!(w.open(&EpochKey::from_bytes(family, 8, bytes())).is_err());
        assert!(w.open(&EpochKey::from_bytes(child, 7, bytes())).is_err());
        assert!(w.open(&EpochKey::generate(family, 7).unwrap()).is_err());
        // Any change breaks the signature; signed again by someone else, it still doesn't open as another epoch.
        let mut moved = w.clone();
        moved.body.epoch = 4;
        assert_eq!(moved.open(&parent).unwrap_err(), CryptoError::Signature);
        let mallory = AccountKeys::generate().unwrap();
        moved.body.author = mallory.identity_public();
        moved.sig = mallory.sign("child-wrap", &postcard::to_stdvec(&moved.body).unwrap());
        moved.verify().unwrap();
        assert_eq!(moved.open(&parent).unwrap_err(), CryptoError::Decrypt);

        // It travels as a key event, small enough to be cheap: one per child, whatever the parent's size.
        let b = KeyPayload::Child(w.clone()).to_bytes().unwrap();
        assert!(b.len() < 260, "{}", b.len());
        assert_eq!(KeyPayload::from_bytes(&b).unwrap(), KeyPayload::Child(w));
    }
}
