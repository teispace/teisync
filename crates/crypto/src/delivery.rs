//! How keys and membership travel between devices through a blind server (design §7.3).
//!
//! - An [`AccountCard`] publishes an account's box key (ABK), signed by its identity (AIK). Members look a card
//!   up to add an account to a space; the identity is the trust anchor, the box key is what wraps go to.
//! - A [`KeyPayload`] is one key event of a space: a membership log entry, a member device's certificate, or an
//!   epoch key wrapped to one account. Every kind is signed by an account identity, so a server that can only
//!   store and relay them can't forge one: an HPKE wrap on its own is unauthenticated (anyone can seal to a
//!   public key), which is why [`SignedWrap`] carries the wrapping admin's signature.
//! - An [`AccountBox`] hands an account's random box keys (made when it revokes a device) to its remaining
//!   devices: every seed so far, sealed to each device's own box key, signed by the account identity.
//! - [`seal_at_rest`] and [`open_at_rest`] keep secrets on the device (epoch keys, device key seeds) sealed under
//!   the account's vault key, which derives from the root key the host keeps in its key store.

use serde::{Deserialize, Serialize};
use teisync_foundation::{DeviceId, SpaceId};

use crate::CryptoError;
use crate::keys::{AccountKeys, BoxKeys, BoxPublic, DeviceCert, DeviceKeys, EpochKey, SignPublic, sig_serde, verify};
use crate::membership::Entry;
use crate::prim::{Secret32, open, random, seal};
use crate::wrap::{Sealed, open_for_device, seal_to, unwrap_epoch, unwrap_epoch_box, wrap_epoch};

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
    /// The card of `keys`, with the box key derived from the root.
    pub fn new(keys: &AccountKeys) -> Result<Self, CryptoError> {
        Self::with_box(keys, keys.box_public())
    }

    /// The card of `keys` with box key `boxk` (the account's newest random box, after it revoked a device).
    pub fn with_box(keys: &AccountKeys, boxk: BoxPublic) -> Result<Self, CryptoError> {
        let body = CardBody { identity: keys.identity_public(), boxk };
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

    /// Checks the signature and unwraps the key with one of the account's random box keys.
    pub fn open_box(&self, keys: &BoxKeys) -> Result<EpochKey, CryptoError> {
        self.verify()?;
        unwrap_epoch_box(keys, self.body.space, self.body.epoch, &self.body.key)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct BoxBody {
    identity: SignPublic,
    generation: u32,
    boxk: BoxPublic,
    grants: Vec<(DeviceId, Sealed)>,
}

/// An account's random box keys for its devices (design §7.3, revoking a device): generation `n` and its public
/// key, and for each device the account keeps, every seed of generations 1 to `n` sealed to that device's box
/// key. Signed by the account identity. The server stores it and hands it to the account's devices; it can't
/// open a grant, and a revoked device has no grant of a generation made after it was revoked.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AccountBox {
    body: BoxBody,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

fn grant_ctx(identity: SignPublic, generation: u32, device: DeviceId) -> Vec<u8> {
    [identity.0.as_slice(), &generation.to_be_bytes(), device.as_bytes()].concat()
}

impl AccountBox {
    /// Seals `seeds` (generations 1 to `seeds.len()`, oldest first) to each of `devices` (id and device box key),
    /// signed by `account`. The newest seed is the account's box from now on.
    pub fn new(
        account: &AccountKeys,
        seeds: &[BoxKeys],
        devices: &[(DeviceId, BoxPublic)],
    ) -> Result<Self, CryptoError> {
        let newest = seeds.last().ok_or(CryptoError::Malformed("no box key"))?;
        let generation = u32::try_from(seeds.len()).map_err(|_| CryptoError::Malformed("box generation"))?;
        let identity = account.identity_public();
        let plain: Vec<[u8; 32]> = seeds.iter().map(|b| *b.seed().expose()).collect();
        let mut plain = postcard::to_stdvec(&plain).map_err(|_| CryptoError::Malformed("box seeds"))?;
        let grants = devices
            .iter()
            .map(|(d, to)| Ok((*d, seal_to(*to, "account-box", &grant_ctx(identity, generation, *d), &plain)?)))
            .collect::<Result<Vec<_>, CryptoError>>();
        zeroize::Zeroize::zeroize(&mut plain);
        let body = BoxBody { identity, generation, boxk: newest.public(), grants: grants? };
        Ok(Self { sig: account.sign("account-box", &bytes_of(&body, "account box")?), body })
    }

    /// Checks the account identity's signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        verify(&self.body.identity, "account-box", &bytes_of(&self.body, "account box")?, &self.sig)
    }

    /// The account identity.
    pub fn identity(&self) -> SignPublic {
        self.body.identity
    }

    /// The generation (1 for the first random box).
    pub fn generation(&self) -> u32 {
        self.body.generation
    }

    /// The newest box key's public half (the account's card carries it).
    pub fn boxk(&self) -> BoxPublic {
        self.body.boxk
    }

    /// The devices it has a grant for.
    pub fn devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.body.grants.iter().map(|(d, _)| *d)
    }

    /// The postcard bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        bytes_of(self, "account box")
    }

    /// An account box from bytes, its signature checked.
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let v: Self = postcard::from_bytes(b).map_err(|_| CryptoError::Malformed("account box"))?;
        v.verify()?;
        Ok(v)
    }

    /// Opens this device's grant: every box key of generations 1 to [`AccountBox::generation`], oldest first.
    /// Checks the signature, that the box is `account`'s, and that the newest seed matches the signed public key.
    pub fn open(
        &self,
        account: &AccountKeys,
        device: DeviceId,
        keys: &DeviceKeys,
    ) -> Result<Vec<BoxKeys>, CryptoError> {
        self.verify()?;
        if self.body.identity != account.identity_public() {
            return Err(CryptoError::Malformed("another account's box"));
        }
        let (_, sealed) = self
            .body
            .grants
            .iter()
            .find(|(d, _)| *d == device)
            .ok_or(CryptoError::Malformed("no grant for this device"))?;
        let mut plain =
            open_for_device(keys, sealed, "account-box", &grant_ctx(self.body.identity, self.body.generation, device))?;
        let seeds: Result<Vec<[u8; 32]>, _> = postcard::from_bytes(&plain);
        zeroize::Zeroize::zeroize(&mut plain);
        let seeds = seeds.map_err(|_| CryptoError::Malformed("box seeds"))?;
        let out: Vec<BoxKeys> = seeds.into_iter().map(|s| BoxKeys::from_seed(Secret32::from_bytes(s))).collect();
        if u32::try_from(out.len()).ok() != Some(self.body.generation)
            || out.last().map(BoxKeys::public) != Some(self.body.boxk)
        {
            return Err(CryptoError::Decrypt);
        }
        Ok(out)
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
    fn account_boxes_reach_only_the_devices_named() {
        let alice = AccountKeys::generate().unwrap();
        let (d1, d2, gone) =
            (DeviceKeys::generate().unwrap(), DeviceKeys::generate().unwrap(), DeviceKeys::generate().unwrap());
        let (i1, i2, ig) = (DeviceId::new_random(), DeviceId::new_random(), DeviceId::new_random());
        let seeds = vec![BoxKeys::generate().unwrap(), BoxKeys::generate().unwrap()];
        let b = AccountBox::new(&alice, &seeds, &[(i1, d1.public().boxk), (i2, d2.public().boxk)]).unwrap();
        assert_eq!((b.generation(), b.boxk(), b.identity()), (2, seeds[1].public(), alice.identity_public()));
        let back = AccountBox::from_bytes(&b.to_bytes().unwrap()).unwrap();
        let opened = back.open(&alice, i2, &d2).unwrap();
        assert_eq!(
            opened.iter().map(BoxKeys::public).collect::<Vec<_>>(),
            seeds.iter().map(BoxKeys::public).collect::<Vec<_>>()
        );
        assert!(b.open(&alice, ig, &gone).is_err(), "no grant for a device left out");
        assert_eq!(b.open(&alice, i1, &d2).unwrap_err(), CryptoError::Decrypt, "a grant opens only for its device");
        assert!(b.open(&AccountKeys::generate().unwrap(), i1, &d1).is_err(), "another account");
        let mut forged = b.clone();
        forged.body.generation = 3;
        assert_eq!(AccountBox::from_bytes(&forged.to_bytes().unwrap()).unwrap_err(), CryptoError::Signature);

        // A wrap to the new box opens with it, and not with the derived one.
        let space = SpaceId::new_v7(1);
        let key = EpochKey::generate(space, 4).unwrap();
        let w = SignedWrap::new(&alice, &key, alice.identity_public(), seeds[1].public()).unwrap();
        assert_eq!(w.open_box(&opened[1]).unwrap().secret(), key.secret());
        assert!(w.open(&alice).is_err() && w.open_box(&opened[0]).is_err());
        assert_eq!(
            AccountCard::from_bytes(&AccountCard::with_box(&alice, seeds[1].public()).unwrap().to_bytes().unwrap())
                .unwrap()
                .boxk(),
            seeds[1].public()
        );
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
