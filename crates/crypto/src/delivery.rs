//! How keys and membership travel between devices through a blind server (design §7.3).
//!
//! - An [`AccountCard`] publishes an account's box key (ABK) and the ML-KEM key that goes with it, signed by its
//!   identity (AIK). Members look a card up to add an account to a space; the identity is the trust anchor, the
//!   box keys are what wraps go to.
//! - A [`KeyPayload`] is one key event of a space: a membership log entry, a member device's certificate, or an
//!   epoch key wrapped to one account. Every kind is signed by an account identity, so a server that can only
//!   store and relay them can't forge one: a KEM wrap on its own is unauthenticated (anyone can seal to a
//!   public key), which is why [`SignedWrap`] carries the wrapping admin's signature.
//! - A [`ChildWrap`] is the epoch key of a space with a parent, sealed once for all the parent's members.
//! - An [`AccountBox`] hands an account's random box keys (made when it revokes a device) to its remaining
//!   devices: every seed so far, sealed to each device's own box keys, signed by the account identity.
//! - [`seal_at_rest`] and [`open_at_rest`] keep secrets on the device (epoch keys, device key seeds) sealed under
//!   the account's vault key, which derives from the root key the host keeps in its key store.
//!
//! **Formats.** Cards, wraps and account boxes come in two formats. Format 1 is what teisync wrote before hybrid
//! wraps; every format-1 object still reads and verifies. Format 2 signs the ML-KEM key with the rest (cards),
//! or carries a [`Wrap`] of either kind (wraps and account boxes), under its own signature purpose (`…-v2`), so a
//! format-2 object can't be turned into a format-1 one. Everything this crate makes now is format 2; a wrap inside
//! is hybrid exactly when the recipient published an ML-KEM key.
//!
//! **Sizes** (postcard): a card is 129 bytes in format 1 and 1323 in format 2. A signed epoch wrap is about 260
//! bytes classic and 1350 hybrid: the hybrid format costs 1090 bytes more per member per epoch. An account box
//! grant costs the same 1090 bytes more per device with an ML-KEM key.

use serde::{Deserialize, Serialize};
use teisync_foundation::{DeviceId, SpaceId};

use crate::CryptoError;
use crate::child::ChildWrap;
use crate::keys::{
    AccountKeys, BoxKeys, BoxPublic, CertV1, CertV2, DeviceCert, DeviceKeys, EpochKey, SignPublic, Versioned,
    read_versioned, sig_serde, verify, write_v2,
};
use crate::membership::Entry;
use crate::pq::PqPublic;
use crate::prim::{Secret32, open_framed, seal_framed};
use crate::wrap::{Recipient, Sealed, Wrap, open_wrap, seal_wrap, unwrap_epoch, unwrap_epoch_box, wrap_epoch};

fn bytes_of<T: Serialize>(v: &T, what: &'static str) -> Result<Vec<u8>, CryptoError> {
    postcard::to_stdvec(v).map_err(|_| CryptoError::Malformed(what))
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct CardBody {
    identity: SignPublic,
    boxk: BoxPublic,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct CardBodyV2 {
    identity: SignPublic,
    boxk: BoxPublic,
    pq: PqPublic,
}

#[derive(Serialize, Deserialize)]
struct CardV1 {
    body: CardBody,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

#[derive(Serialize, Deserialize)]
struct CardV2 {
    body: CardBodyV2,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// An account's public keys: its identity, its box key, and (format 2) the box's ML-KEM key, signed by the
/// identity.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AccountCard {
    identity: SignPublic,
    boxk: BoxPublic,
    pq: Option<PqPublic>,
    sig: [u8; 64],
}

impl AccountCard {
    /// The card of `keys`, with the box keys derived from the root.
    pub fn new(keys: &AccountKeys) -> Result<Self, CryptoError> {
        Self::with_box(keys, &Recipient::hybrid(keys.box_public(), keys.pq_public().clone()))
    }

    /// The card of `keys` with box keys `to` (the account's newest random box, after it revoked a device).
    pub fn with_box(keys: &AccountKeys, to: &Recipient) -> Result<Self, CryptoError> {
        let identity = keys.identity_public();
        let sig = match &to.pq {
            None => keys.sign("account-card", &bytes_of(&CardBody { identity, boxk: to.boxk }, "card")?),
            Some(pq) => keys
                .sign("account-card-v2", &bytes_of(&CardBodyV2 { identity, boxk: to.boxk, pq: pq.clone() }, "card")?),
        };
        Ok(Self { identity, boxk: to.boxk, pq: to.pq.clone(), sig })
    }

    /// Checks the signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        match &self.pq {
            None => verify(
                &self.identity,
                "account-card",
                &bytes_of(&CardBody { identity: self.identity, boxk: self.boxk }, "card")?,
                &self.sig,
            ),
            Some(pq) => verify(
                &self.identity,
                "account-card-v2",
                &bytes_of(&CardBodyV2 { identity: self.identity, boxk: self.boxk, pq: pq.clone() }, "card")?,
                &self.sig,
            ),
        }
    }

    /// The account identity.
    pub fn identity(&self) -> SignPublic {
        self.identity
    }

    /// The account box key (epoch keys are wrapped to it).
    pub fn boxk(&self) -> BoxPublic {
        self.boxk
    }

    /// The ML-KEM key that goes with the box key (`None` on a format-1 card).
    pub fn pq(&self) -> Option<&PqPublic> {
        self.pq.as_ref()
    }

    /// Where epoch keys for this account go.
    pub fn recipient(&self) -> Recipient {
        Recipient { boxk: self.boxk, pq: self.pq.clone() }
    }

    /// The format: 2 when it carries an ML-KEM key, else 1.
    pub fn version(&self) -> u8 {
        if self.pq.is_some() { 2 } else { 1 }
    }

    /// The bytes: postcard for format 1, a prefix and postcard for format 2.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let body = CardBody { identity: self.identity, boxk: self.boxk };
        match &self.pq {
            None => bytes_of(&CardV1 { body, sig: self.sig }, "card"),
            Some(pq) => write_v2(
                &CardV2 {
                    body: CardBodyV2 { identity: self.identity, boxk: self.boxk, pq: pq.clone() },
                    sig: self.sig,
                },
                "card",
            ),
        }
    }

    /// A card from bytes in either format, checked.
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let c = match read_versioned::<CardV2, CardV1>(b).ok_or(CryptoError::Malformed("card"))? {
            Versioned::V2(c) => Self { identity: c.body.identity, boxk: c.body.boxk, pq: Some(c.body.pq), sig: c.sig },
            Versioned::V1(c) => Self { identity: c.body.identity, boxk: c.body.boxk, pq: None, sig: c.sig },
        };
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

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct WrapBodyV2 {
    space: SpaceId,
    epoch: u32,
    to: SignPublic,
    key: Wrap,
    author: SignPublic,
}

/// A signed wrap as format 1 encodes it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(crate) struct WrapV1 {
    body: WrapBody,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// A signed wrap as format 2 encodes it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(crate) struct WrapV2 {
    body: WrapBodyV2,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// An epoch key wrapped to one account, signed by the member who wrapped it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedWrap {
    v: u8,
    space: SpaceId,
    epoch: u32,
    to: SignPublic,
    key: Wrap,
    author: SignPublic,
    sig: [u8; 64],
}

impl SignedWrap {
    /// Wraps `key` as `author` to the member with identity `to` and box keys `recipient` (hybrid when it has an
    /// ML-KEM key: take it from the space's log, [`crate::membership::Log::recipient`]).
    pub fn new(
        author: &AccountKeys,
        key: &EpochKey,
        to: SignPublic,
        recipient: &Recipient,
    ) -> Result<Self, CryptoError> {
        let body = WrapBodyV2 {
            space: key.space,
            epoch: key.epoch,
            to,
            key: wrap_epoch(key, recipient)?,
            author: author.identity_public(),
        };
        let sig = author.sign("epoch-wrap-v2", &bytes_of(&body, "wrap")?);
        Ok(Self::from_v2(WrapV2 { body, sig }))
    }

    fn from_v2(w: WrapV2) -> Self {
        let b = w.body;
        Self { v: 2, space: b.space, epoch: b.epoch, to: b.to, key: b.key, author: b.author, sig: w.sig }
    }

    fn from_v1(w: WrapV1) -> Self {
        let b = w.body;
        Self { v: 1, space: b.space, epoch: b.epoch, to: b.to, key: Wrap::Classic(b.key), author: b.author, sig: w.sig }
    }

    pub(crate) fn wire(&self) -> Versioned<WrapV2, WrapV1> {
        match (&self.key, self.v) {
            (Wrap::Classic(s), 1) => Versioned::V1(WrapV1 {
                body: WrapBody {
                    space: self.space,
                    epoch: self.epoch,
                    to: self.to,
                    key: s.clone(),
                    author: self.author,
                },
                sig: self.sig,
            }),
            (key, _) => Versioned::V2(WrapV2 {
                body: WrapBodyV2 {
                    space: self.space,
                    epoch: self.epoch,
                    to: self.to,
                    key: key.clone(),
                    author: self.author,
                },
                sig: self.sig,
            }),
        }
    }

    /// Checks the author's signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        match self.wire() {
            Versioned::V2(w) => verify(&self.author, "epoch-wrap-v2", &bytes_of(&w.body, "wrap")?, &self.sig),
            Versioned::V1(w) => verify(&self.author, "epoch-wrap", &bytes_of(&w.body, "wrap")?, &self.sig),
        }
    }

    /// The space.
    pub fn space(&self) -> SpaceId {
        self.space
    }

    /// The epoch.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Who wrapped it.
    pub fn author(&self) -> SignPublic {
        self.author
    }

    /// The identity of the account it is for.
    pub fn to(&self) -> SignPublic {
        self.to
    }

    /// The box key it is wrapped to.
    pub fn recipient(&self) -> BoxPublic {
        self.key.recipient()
    }

    /// Whether the key inside is wrapped with the hybrid KEM.
    pub fn is_hybrid(&self) -> bool {
        self.key.is_hybrid()
    }

    /// The container format (1 or 2).
    pub fn version(&self) -> u8 {
        self.v
    }

    /// Checks the signature and unwraps the key with this account's box key.
    pub fn open(&self, keys: &AccountKeys) -> Result<EpochKey, CryptoError> {
        self.verify()?;
        unwrap_epoch(keys, self.space, self.epoch, &self.key)
    }

    /// Checks the signature and unwraps the key with one of the account's random box keys.
    pub fn open_box(&self, keys: &BoxKeys) -> Result<EpochKey, CryptoError> {
        self.verify()?;
        unwrap_epoch_box(keys, self.space, self.epoch, &self.key)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct BoxBody {
    identity: SignPublic,
    generation: u32,
    boxk: BoxPublic,
    grants: Vec<(DeviceId, Sealed)>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct BoxBodyV2 {
    identity: SignPublic,
    generation: u32,
    boxk: BoxPublic,
    grants: Vec<(DeviceId, Wrap)>,
}

#[derive(Serialize, Deserialize)]
struct BoxV1 {
    body: BoxBody,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

#[derive(Serialize, Deserialize)]
struct BoxV2 {
    body: BoxBodyV2,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// An account's random box keys for its devices (design §7.3, revoking a device): generation `n` and its public
/// key, and for each device the account keeps, every seed of generations 1 to `n` sealed to that device's box
/// keys (hybrid for a device whose certificate has an ML-KEM key). Signed by the account identity. The server
/// stores it and hands it to the account's devices; it can't open a grant, and a revoked device has no grant of a
/// generation made after it was revoked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AccountBox {
    v: u8,
    identity: SignPublic,
    generation: u32,
    boxk: BoxPublic,
    grants: Vec<(DeviceId, Wrap)>,
    sig: [u8; 64],
}

fn grant_ctx(identity: SignPublic, generation: u32, device: DeviceId) -> Vec<u8> {
    [identity.0.as_slice(), &generation.to_be_bytes(), device.as_bytes()].concat()
}

impl AccountBox {
    /// Seals `seeds` (generations 1 to `seeds.len()`, oldest first) to each of `devices` (id and device box keys,
    /// from its checked certificate), signed by `account`. The newest seed is the account's box from now on.
    pub fn new(
        account: &AccountKeys,
        seeds: &[BoxKeys],
        devices: &[(DeviceId, Recipient)],
    ) -> Result<Self, CryptoError> {
        let newest = seeds.last().ok_or(CryptoError::Malformed("no box key"))?;
        let generation = u32::try_from(seeds.len()).map_err(|_| CryptoError::Malformed("box generation"))?;
        let identity = account.identity_public();
        let plain: Vec<[u8; 32]> = seeds.iter().map(|b| *b.seed().expose()).collect();
        let mut plain = postcard::to_stdvec(&plain).map_err(|_| CryptoError::Malformed("box seeds"))?;
        let grants = devices
            .iter()
            .map(|(d, to)| Ok((*d, seal_wrap(to, "account-box", &grant_ctx(identity, generation, *d), &plain)?)))
            .collect::<Result<Vec<_>, CryptoError>>();
        zeroize::Zeroize::zeroize(&mut plain);
        let body = BoxBodyV2 { identity, generation, boxk: newest.public(), grants: grants? };
        let sig = account.sign("account-box-v2", &bytes_of(&body, "account box")?);
        Ok(Self { v: 2, identity, generation, boxk: body.boxk, grants: body.grants, sig })
    }

    fn signed_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        if self.v == 1 {
            let grants = self
                .grants
                .iter()
                .map(|(d, w)| match w {
                    Wrap::Classic(s) => Ok((*d, s.clone())),
                    Wrap::Hybrid(_) => Err(CryptoError::Malformed("account box")),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let body = BoxBody { identity: self.identity, generation: self.generation, boxk: self.boxk, grants };
            bytes_of(&body, "account box")
        } else {
            bytes_of(&self.body_v2(), "account box")
        }
    }

    fn body_v2(&self) -> BoxBodyV2 {
        BoxBodyV2 { identity: self.identity, generation: self.generation, boxk: self.boxk, grants: self.grants.clone() }
    }

    /// Checks the account identity's signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        let purpose = if self.v == 1 { "account-box" } else { "account-box-v2" };
        verify(&self.identity, purpose, &self.signed_bytes()?, &self.sig)
    }

    /// The account identity.
    pub fn identity(&self) -> SignPublic {
        self.identity
    }

    /// The generation (1 for the first random box).
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// The newest box key's public half (the account's card carries it).
    pub fn boxk(&self) -> BoxPublic {
        self.boxk
    }

    /// The devices it has a grant for.
    pub fn devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.grants.iter().map(|(d, _)| *d)
    }

    /// Whether `device`'s grant is hybrid (`None`: it has none).
    pub fn hybrid_for(&self, device: DeviceId) -> Option<bool> {
        self.grants.iter().find(|(d, _)| *d == device).map(|(_, w)| w.is_hybrid())
    }

    /// The container format (1 or 2).
    pub fn version(&self) -> u8 {
        self.v
    }

    /// The bytes: postcard for format 1, a prefix and postcard for format 2.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        if self.v == 1 {
            let mut out = self.signed_bytes()?;
            out.extend_from_slice(&bytes_of(&SigOnly { sig: self.sig }, "account box")?);
            Ok(out)
        } else {
            write_v2(&BoxV2 { body: self.body_v2(), sig: self.sig }, "account box")
        }
    }

    /// An account box from bytes in either format, its signature checked.
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let v = match read_versioned::<BoxV2, BoxV1>(b).ok_or(CryptoError::Malformed("account box"))? {
            Versioned::V2(x) => Self {
                v: 2,
                identity: x.body.identity,
                generation: x.body.generation,
                boxk: x.body.boxk,
                grants: x.body.grants,
                sig: x.sig,
            },
            Versioned::V1(x) => Self {
                v: 1,
                identity: x.body.identity,
                generation: x.body.generation,
                boxk: x.body.boxk,
                grants: x.body.grants.into_iter().map(|(d, s)| (d, Wrap::Classic(s))).collect(),
                sig: x.sig,
            },
        };
        v.verify()?;
        Ok(v)
    }

    /// Opens this device's grant: every box key of generations 1 to [`AccountBox::generation`], oldest first.
    /// Checks the signature, that the box is `account`'s, and that the newest seed matches the signed public key.
    /// With `require_hybrid` (this device published an ML-KEM key), a classic grant is refused as a downgrade.
    pub fn open(
        &self,
        account: &AccountKeys,
        device: DeviceId,
        keys: &DeviceKeys,
        require_hybrid: bool,
    ) -> Result<Vec<BoxKeys>, CryptoError> {
        self.verify()?;
        if self.identity != account.identity_public() {
            return Err(CryptoError::Malformed("another account's box"));
        }
        let (_, sealed) =
            self.grants.iter().find(|(d, _)| *d == device).ok_or(CryptoError::Malformed("no grant for this device"))?;
        let mut plain = open_wrap(
            &keys.holder(),
            sealed,
            "account-box",
            &grant_ctx(self.identity, self.generation, device),
            require_hybrid,
        )?;
        let seeds: Result<Vec<[u8; 32]>, _> = postcard::from_bytes(&plain);
        zeroize::Zeroize::zeroize(&mut plain);
        let seeds = seeds.map_err(|_| CryptoError::Malformed("box seeds"))?;
        let out: Vec<BoxKeys> = seeds.into_iter().map(|s| BoxKeys::from_seed(Secret32::from_bytes(s))).collect();
        if u32::try_from(out.len()).ok() != Some(self.generation) || out.last().map(BoxKeys::public) != Some(self.boxk)
        {
            return Err(CryptoError::Decrypt);
        }
        Ok(out)
    }
}

#[derive(Serialize)]
struct SigOnly {
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// One key event of a space (the payload of a `KeyEvent` frame).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum KeyPayload {
    /// The next entry of the membership log. Public: the server checks it and enforces it.
    Member(Entry),
    /// A member device's certificate, so members can check what it seals.
    Device(DeviceCert),
    /// An epoch key for one account. Opaque to the server.
    Epoch(SignedWrap),
    /// A child space's epoch key, for every member of its parent. Opaque to the server.
    Child(ChildWrap),
    /// The space's rules policy for one epoch, signed by an admin (design §7.3): public, the server enforces it.
    Policy(crate::policy::Policy),
    /// An MLS commit, welcome or group info of a space whose keys come from an MLS group ([`crate::mls`]). The MLS
    /// bytes are opaque to the server; who signed it, its epoch and its kind are not.
    Mls(crate::mls::MlsEvent),
}

/// The wire tag of [`KeyPayload::Mls`] (its place in `PayloadWire`, one postcard varint byte).
const MLS_TAG: u8 = 7;

/// How a [`KeyPayload`] is encoded: format-1 kinds keep their tags, format 2 adds new ones.
#[derive(Serialize, Deserialize)]
enum PayloadWire {
    Member(Entry),
    Device(CertV1),
    Epoch(WrapV1),
    DeviceV2(CertV2),
    EpochV2(WrapV2),
    Child(ChildWrap),
    Policy(crate::policy::Policy),
    Mls(crate::mls::MlsEvent),
}

impl KeyPayload {
    /// The postcard bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let wire = match self {
            Self::Member(e) => PayloadWire::Member(e.clone()),
            Self::Device(c) => match c.wire() {
                Versioned::V2(c) => PayloadWire::DeviceV2(c),
                Versioned::V1(c) => PayloadWire::Device(c),
            },
            Self::Epoch(w) => match w.wire() {
                Versioned::V2(w) => PayloadWire::EpochV2(w),
                Versioned::V1(w) => PayloadWire::Epoch(w),
            },
            Self::Child(w) => PayloadWire::Child(w.clone()),
            Self::Policy(p) => PayloadWire::Policy(p.clone()),
            Self::Mls(m) => PayloadWire::Mls(m.clone()),
        };
        bytes_of(&wire, "key event")
    }

    /// Whether `b` is the bytes of a [`KeyPayload::Mls`], by its tag alone (nothing else is read): what a server
    /// checks before it reads an event larger than other events may be.
    pub fn is_mls_bytes(b: &[u8]) -> bool {
        b.first() == Some(&MLS_TAG)
    }

    /// Reads [`KeyPayload::to_bytes`] (signatures are not checked here).
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let wire: PayloadWire = postcard::from_bytes(b).map_err(|_| CryptoError::Malformed("key event"))?;
        Ok(match wire {
            PayloadWire::Member(e) => Self::Member(e),
            PayloadWire::Device(c) => Self::Device(DeviceCert::from_wire(Versioned::V1(c))),
            PayloadWire::DeviceV2(c) => Self::Device(DeviceCert::from_wire(Versioned::V2(c))),
            PayloadWire::Epoch(w) => Self::Epoch(SignedWrap::from_v1(w)),
            PayloadWire::EpochV2(w) => Self::Epoch(SignedWrap::from_v2(w)),
            PayloadWire::Child(w) => Self::Child(w),
            PayloadWire::Policy(p) => Self::Policy(p),
            PayloadWire::Mls(m) => Self::Mls(m),
        })
    }

    /// The epoch it concerns (0 for membership entries and certificates).
    pub fn epoch(&self) -> u32 {
        match self {
            Self::Epoch(w) => w.epoch(),
            Self::Child(w) => w.epoch(),
            Self::Policy(p) => p.epoch(),
            Self::Mls(m) => m.epoch(),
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
    seal_framed(vault, &aad(purpose, ctx), secret)
}

/// Opens [`seal_at_rest`].
pub fn open_at_rest(vault: &Secret32, purpose: &str, ctx: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    open_framed(vault, &aad(purpose, ctx), sealed, "sealed secret")
}

#[cfg(test)]
pub(crate) mod legacy {
    //! Format-1 objects as teisync wrote them before hybrid wraps, for the tests that check they still read.

    use super::*;
    use crate::wrap::seal_to;

    pub(crate) fn card(keys: &AccountKeys) -> Vec<u8> {
        let body = CardBody { identity: keys.identity_public(), boxk: keys.box_public() };
        let sig = keys.sign("account-card", &bytes_of(&body, "card").unwrap());
        bytes_of(&CardV1 { body, sig }, "card").unwrap()
    }

    pub(crate) fn wrap(author: &AccountKeys, key: &EpochKey, to: SignPublic, boxk: BoxPublic) -> Vec<u8> {
        let ctx = [key.space.as_bytes().as_slice(), &key.epoch.to_be_bytes()].concat();
        let body = WrapBody {
            space: key.space,
            epoch: key.epoch,
            to,
            key: seal_to(boxk, "wrap", &ctx, key.secret().expose()).unwrap(),
            author: author.identity_public(),
        };
        let sig = author.sign("epoch-wrap", &bytes_of(&body, "wrap").unwrap());
        bytes_of(&PayloadWire::Epoch(WrapV1 { body, sig }), "wrap").unwrap()
    }

    pub(crate) fn account_box(account: &AccountKeys, seeds: &[BoxKeys], devices: &[(DeviceId, BoxPublic)]) -> Vec<u8> {
        let generation = seeds.len() as u32;
        let identity = account.identity_public();
        let plain: Vec<[u8; 32]> = seeds.iter().map(|b| *b.seed().expose()).collect();
        let plain = postcard::to_stdvec(&plain).unwrap();
        let grants = devices
            .iter()
            .map(|(d, to)| (*d, seal_to(*to, "account-box", &grant_ctx(identity, generation, *d), &plain).unwrap()))
            .collect();
        let body = BoxBody { identity, generation, boxk: seeds.last().unwrap().public(), grants };
        let sig = account.sign("account-box", &bytes_of(&body, "account box").unwrap());
        bytes_of(&BoxV1 { body, sig }, "account box").unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{DeviceKeys, DevicePublic, Secret};
    use crate::membership::{Action, Log};
    use teisync_foundation::DeviceId;

    fn hybrid(k: &AccountKeys) -> Recipient {
        Recipient::hybrid(k.box_public(), k.pq_public().clone())
    }

    #[test]
    fn cards_wraps_and_payloads_round_trip() {
        let alice = AccountKeys::generate().unwrap();
        let bob = AccountKeys::generate().unwrap();
        let card = AccountCard::new(&bob).unwrap();
        let bytes = card.to_bytes().unwrap();
        assert_eq!(bytes.len(), 1323, "the documented size");
        let back = AccountCard::from_bytes(&bytes).unwrap();
        assert_eq!(
            (back.identity(), back.boxk(), back.pq()),
            (bob.identity_public(), bob.box_public(), Some(bob.pq_public()))
        );
        assert_eq!(back.recipient(), hybrid(&bob));
        let mut forged = card.clone();
        forged.boxk = alice.box_public();
        assert!(AccountCard::from_bytes(&forged.to_bytes().unwrap()).is_err());
        let mut stripped = card.clone();
        stripped.pq = None;
        assert!(AccountCard::from_bytes(&stripped.to_bytes().unwrap()).is_err(), "the ML-KEM key is signed");
        // A format-1 card still reads, and says it has no ML-KEM key.
        let old = AccountCard::from_bytes(&legacy::card(&bob)).unwrap();
        assert_eq!((old.version(), old.pq(), old.to_bytes().unwrap().len()), (1, None, 129));
        assert_eq!(old.recipient(), Recipient::classic(bob.box_public()));

        let space = SpaceId::new_v7(1);
        let key = EpochKey::generate(space, 0).unwrap();
        let w = SignedWrap::new(&alice, &key, bob.identity_public(), &hybrid(&bob)).unwrap();
        assert!(w.is_hybrid() && w.version() == 2);
        assert_eq!(
            (w.to(), w.recipient(), w.author()),
            (bob.identity_public(), bob.box_public(), alice.identity_public())
        );
        assert_eq!(w.open(&bob).unwrap().secret(), key.secret());
        assert!(w.open(&alice).is_err(), "the wrong recipient");
        // A server can seal to Bob too, but can't sign as a member.
        let mut forged = w.clone();
        forged.key = wrap_epoch(&EpochKey::generate(space, 0).unwrap(), &hybrid(&bob)).unwrap();
        assert_eq!(forged.open(&bob).unwrap_err(), CryptoError::Signature);
        // Nor turn the hybrid wrap into a classic one: the signature covers the format.
        let mut downgraded = w.clone();
        downgraded.key = wrap_epoch(&key, &Recipient::classic(bob.box_public())).unwrap();
        assert_eq!(downgraded.open(&bob).unwrap_err(), CryptoError::Signature);
        let classic =
            SignedWrap::new(&alice, &key, bob.identity_public(), &Recipient::classic(bob.box_public())).unwrap();
        let (h, c) = (KeyPayload::Epoch(w.clone()).to_bytes().unwrap(), KeyPayload::Epoch(classic).to_bytes().unwrap());
        assert_eq!(h.len() - c.len(), 1090, "the documented extra bytes per member per epoch");
        assert!(c.len() < 300 && h.len() < 1400, "{} {}", c.len(), h.len());

        // A format-1 wrap still reads and opens.
        let old = KeyPayload::from_bytes(&legacy::wrap(&alice, &key, bob.identity_public(), bob.box_public())).unwrap();
        let KeyPayload::Epoch(old) = old else { panic!("an epoch wrap") };
        assert!(old.version() == 1 && !old.is_hybrid());
        assert_eq!(old.open(&bob).unwrap().secret(), key.secret());

        let log = Log::genesis(space, &alice).unwrap();
        let d = DeviceKeys::generate().unwrap();
        let classic_dev = DevicePublic { pq: None, ..d.public() };
        for p in [
            KeyPayload::Member(log.entries()[0].clone()),
            KeyPayload::Device(alice.certify(DeviceId::new_random(), &d.public(), 1)),
            KeyPayload::Device(alice.certify(DeviceId::new_random(), &classic_dev, 1)),
            KeyPayload::Epoch(w),
            KeyPayload::Epoch(old),
        ] {
            assert_eq!(KeyPayload::from_bytes(&p.to_bytes().unwrap()).unwrap(), p);
        }
        let bind = log
            .sign(
                &alice,
                Action::BindPq {
                    account: alice.identity_public(),
                    boxk: alice.box_public(),
                    pq: alice.pq_public().clone(),
                },
            )
            .unwrap();
        assert!(KeyPayload::Member(bind).to_bytes().unwrap().len() < 1500);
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
        let to = |d: &DeviceKeys| Recipient { boxk: d.public().boxk, pq: d.public().pq };
        // d1 is certified with an ML-KEM key, d2 isn't yet: one box serves both.
        let b = AccountBox::new(&alice, &seeds, &[(i1, to(&d1)), (i2, Recipient::classic(d2.public().boxk))]).unwrap();
        assert_eq!((b.generation(), b.boxk(), b.identity()), (2, seeds[1].public(), alice.identity_public()));
        assert_eq!((b.hybrid_for(i1), b.hybrid_for(i2), b.hybrid_for(ig)), (Some(true), Some(false), None));
        let back = AccountBox::from_bytes(&b.to_bytes().unwrap()).unwrap();
        assert_eq!(back, b);
        let opened = back.open(&alice, i2, &d2, false).unwrap();
        assert_eq!(
            opened.iter().map(BoxKeys::public).collect::<Vec<_>>(),
            seeds.iter().map(BoxKeys::public).collect::<Vec<_>>()
        );
        assert_eq!(back.open(&alice, i1, &d1, true).unwrap().len(), 2);
        assert_eq!(back.open(&alice, i2, &d2, true).unwrap_err(), CryptoError::Decrypt, "a classic grant, refused");
        assert!(b.open(&alice, ig, &gone, false).is_err(), "no grant for a device left out");
        assert_eq!(
            b.open(&alice, i1, &d2, false).unwrap_err(),
            CryptoError::Decrypt,
            "a grant opens only for its device"
        );
        assert!(b.open(&AccountKeys::generate().unwrap(), i1, &d1, false).is_err(), "another account");
        let mut forged = b.clone();
        forged.generation = 3;
        assert_eq!(AccountBox::from_bytes(&forged.to_bytes().unwrap()).unwrap_err(), CryptoError::Signature);
        let mut downgraded = b.clone();
        downgraded.grants[0].1 = seal_wrap(&Recipient::classic(d1.public().boxk), "account-box", b"x", b"y").unwrap();
        assert_eq!(AccountBox::from_bytes(&downgraded.to_bytes().unwrap()).unwrap_err(), CryptoError::Signature);
        let one_classic = AccountBox::new(&alice, &seeds, &[(i1, Recipient::classic(d1.public().boxk))]).unwrap();
        let one_hybrid = AccountBox::new(&alice, &seeds, &[(i1, to(&d1))]).unwrap();
        let extra = one_hybrid.to_bytes().unwrap().len() - one_classic.to_bytes().unwrap().len();
        assert_eq!(extra, 1090, "the documented extra bytes per device");

        // A format-1 box still reads and opens.
        let old = AccountBox::from_bytes(&legacy::account_box(&alice, &seeds, &[(i1, d1.public().boxk)])).unwrap();
        assert_eq!((old.version(), old.hybrid_for(i1)), (1, Some(false)));
        assert_eq!(old.open(&alice, i1, &d1, false).unwrap().len(), 2);
        assert_eq!(AccountBox::from_bytes(&old.to_bytes().unwrap()).unwrap(), old);

        // A wrap to the new box opens with it, and not with the derived one.
        let space = SpaceId::new_v7(1);
        let key = EpochKey::generate(space, 4).unwrap();
        let to_box = Recipient::hybrid(seeds[1].public(), seeds[1].pq_public().clone());
        let w = SignedWrap::new(&alice, &key, alice.identity_public(), &to_box).unwrap();
        assert_eq!(w.open_box(&opened[1]).unwrap().secret(), key.secret());
        assert!(w.open(&alice).is_err() && w.open_box(&opened[0]).is_err());
        let card = AccountCard::with_box(&alice, &to_box).unwrap();
        assert_eq!(AccountCard::from_bytes(&card.to_bytes().unwrap()).unwrap().recipient(), to_box);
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
