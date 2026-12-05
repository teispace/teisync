//! How keys and membership travel between devices through a blind server (design §7.3).
//!
//! - An [`AccountCard`] publishes an account's box key (ABK), signed by its identity (AIK). Members look a card
//!   up to add an account to a space; the identity is the trust anchor, the box key is what wraps go to.
//! - A [`KeyPayload`] is one key event of a space: a membership log entry, a member device's certificate, or an
//!   epoch key wrapped to one account. Every kind is signed by an account identity, so a server that can only
//!   store and relay them can't forge one: an HPKE wrap on its own is unauthenticated (anyone can seal to a
//!   public key), which is why [`SignedWrap`] carries the wrapping admin's signature.
//! - [`seal_at_rest`] and [`open_at_rest`] keep secrets on the device (epoch keys, device key seeds) sealed under
//!   the account's vault key, which derives from the root key the host keeps in its key store.

use serde::{Deserialize, Serialize};
use teisync_foundation::SpaceId;

use crate::CryptoError;
use crate::keys::{AccountKeys, BoxPublic, DeviceCert, EpochKey, SignPublic, sig_serde, verify};
use crate::membership::Entry;
use crate::prim::{Secret32, open, random, seal};
use crate::wrap::{Sealed, unwrap_epoch, wrap_epoch};

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct CardBody {
    identity: SignPublic,
    boxk: BoxPublic,
}

/// An account's public keys: its identity and its box key, signed by the identity.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AccountCard {
    body: CardBody,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

fn bytes_of<T: Serialize>(v: &T, what: &'static str) -> Result<Vec<u8>, CryptoError> {
    postcard::to_stdvec(v).map_err(|_| CryptoError::Malformed(what))
}

impl AccountCard {
    /// The card of `keys`.
    pub fn new(keys: &AccountKeys) -> Result<Self, CryptoError> {
        let body = CardBody { identity: keys.identity_public(), boxk: keys.box_public() };
        Ok(Self { sig: keys.sign("account-card", &bytes_of(&body, "card")?), body })
    }

    /// Checks the signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        verify(&self.body.identity, "account-card", &bytes_of(&self.body, "card")?, &self.sig)
    }

    /// The account identity.
    pub fn identity(&self) -> SignPublic {
        self.body.identity
    }

    /// The account box key (epoch keys are wrapped to it).
    pub fn boxk(&self) -> BoxPublic {
        self.body.boxk
    }

    /// The postcard bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        bytes_of(self, "card")
    }

    /// A card from bytes, checked.
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let c: Self = postcard::from_bytes(b).map_err(|_| CryptoError::Malformed("card"))?;
        c.verify()?;
        Ok(c)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct WrapBody {
    space: SpaceId,
    epoch: u32,
    to: SignPublic,
    key: Sealed,
    author: SignPublic,
}

/// An epoch key wrapped to one account, signed by the member who wrapped it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SignedWrap {
    body: WrapBody,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

impl SignedWrap {
    /// Wraps `key` as `author` to the member with identity `to` and box key `boxk`.
    pub fn new(author: &AccountKeys, key: &EpochKey, to: SignPublic, boxk: BoxPublic) -> Result<Self, CryptoError> {
        let body = WrapBody {
            space: key.space,
            epoch: key.epoch,
            to,
            key: wrap_epoch(key, boxk)?,
            author: author.identity_public(),
        };
        Ok(Self { sig: author.sign("epoch-wrap", &bytes_of(&body, "wrap")?), body })
    }

    /// Checks the author's signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        verify(&self.body.author, "epoch-wrap", &bytes_of(&self.body, "wrap")?, &self.sig)
    }

    /// The space.
    pub fn space(&self) -> SpaceId {
        self.body.space
    }

    /// The epoch.
    pub fn epoch(&self) -> u32 {
        self.body.epoch
    }

    /// Who wrapped it.
    pub fn author(&self) -> SignPublic {
        self.body.author
    }

    /// The identity of the account it is for.
    pub fn to(&self) -> SignPublic {
        self.body.to
    }

    /// The box key it is wrapped to.
    pub fn recipient(&self) -> BoxPublic {
        self.body.key.recipient
    }

    /// Checks the signature and unwraps the key with this account's box key.
    pub fn open(&self, keys: &AccountKeys) -> Result<EpochKey, CryptoError> {
        self.verify()?;
        unwrap_epoch(keys, self.body.space, self.body.epoch, &self.body.key)
    }
}

/// One key event of a space (the payload of a `KeyEvent` frame).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KeyPayload {
    /// The next entry of the membership log. Public: the server checks it and enforces it.
    Member(Entry),
    /// A member device's certificate, so members can check what it seals.
    Device(DeviceCert),
    /// An epoch key for one account. Opaque to the server.
    Epoch(SignedWrap),
}

impl KeyPayload {
    /// The postcard bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        bytes_of(self, "key event")
    }

    /// Reads [`KeyPayload::to_bytes`] (signatures are not checked here).
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        postcard::from_bytes(b).map_err(|_| CryptoError::Malformed("key event"))
    }

    /// The epoch it concerns (0 for membership entries and certificates).
    pub fn epoch(&self) -> u32 {
        match self {
            Self::Epoch(w) => w.epoch(),
            Self::Member(_) | Self::Device(_) => 0,
        }
    }
}

fn aad(purpose: &str, ctx: &[u8]) -> Vec<u8> {
    [b"teisync/v1/at-rest/".as_slice(), purpose.as_bytes(), &[0], ctx].concat()
}

/// Seals a secret for storage on this device under `vault` (the account's vault key): `nonce ‖ ciphertext`.
/// `purpose` and `ctx` (such as the space and epoch) are bound in, so a sealed value can't be moved elsewhere.
pub fn seal_at_rest(vault: &Secret32, purpose: &str, ctx: &[u8], secret: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let nonce = random::<24>()?;
    let ct = seal(vault, &nonce, &aad(purpose, ctx), secret)?;
    Ok([nonce.as_slice(), &ct].concat())
}

/// Opens [`seal_at_rest`].
pub fn open_at_rest(vault: &Secret32, purpose: &str, ctx: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (nonce, ct) = sealed.split_first_chunk::<24>().ok_or(CryptoError::Malformed("sealed secret"))?;
    open(vault, nonce, &aad(purpose, ctx), ct)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{DeviceKeys, Secret};
    use crate::membership::{Action, Log};
    use teisync_foundation::DeviceId;

    #[test]
    fn cards_wraps_and_payloads_round_trip() {
        let alice = AccountKeys::generate().unwrap();
        let bob = AccountKeys::generate().unwrap();
        let card = AccountCard::new(&bob).unwrap();
        let back = AccountCard::from_bytes(&card.to_bytes().unwrap()).unwrap();
        assert_eq!((back.identity(), back.boxk()), (bob.identity_public(), bob.box_public()));
        let mut forged = card.clone();
        forged.body.boxk = alice.box_public();
        assert!(AccountCard::from_bytes(&forged.to_bytes().unwrap()).is_err());

        let space = SpaceId::new_v7(1);
        let key = EpochKey::generate(space, 0).unwrap();
        let w = SignedWrap::new(&alice, &key, bob.identity_public(), bob.box_public()).unwrap();
        assert_eq!(
            (w.to(), w.recipient(), w.author()),
            (bob.identity_public(), bob.box_public(), alice.identity_public())
        );
        assert_eq!(w.open(&bob).unwrap().secret(), key.secret());
        assert!(w.open(&alice).is_err());
        // A server can seal to Bob too, but can't sign as a member.
        let mut forged = w.clone();
        forged.body.key = wrap_epoch(&EpochKey::generate(space, 0).unwrap(), bob.box_public()).unwrap();
        assert_eq!(forged.open(&bob).unwrap_err(), CryptoError::Signature);

        let log = Log::genesis(space, &alice).unwrap();
        let d = DeviceKeys::generate().unwrap();
        for p in [
            KeyPayload::Member(log.entries()[0].clone()),
            KeyPayload::Device(alice.certify(DeviceId::new_random(), &d.public(), 1)),
            KeyPayload::Epoch(w),
        ] {
            assert_eq!(KeyPayload::from_bytes(&p.to_bytes().unwrap()).unwrap(), p);
        }
        let add = log.sign(&alice, Action::Rotate { epoch: 1 }).unwrap();
        assert_eq!((add.index(), add.author()), (1, alice.identity_public()));
    }

    #[test]
    fn at_rest_binds_purpose_and_context() {
        let vault = Secret::from_bytes([7; 32]);
        let s = seal_at_rest(&vault, "epoch", b"a", b"secret").unwrap();
        assert_eq!(open_at_rest(&vault, "epoch", b"a", &s).unwrap(), b"secret");
        assert!(open_at_rest(&vault, "epoch", b"b", &s).is_err());
        assert!(open_at_rest(&vault, "device", b"a", &s).is_err());
        assert!(open_at_rest(&Secret::from_bytes([8; 32]), "epoch", b"a", &s).is_err());
        assert!(open_at_rest(&vault, "epoch", b"a", &s[..10]).is_err());
    }
}
