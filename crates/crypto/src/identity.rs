//! Changing an account's identity: a new account root key ("lock everything", design §7.3).
//!
//! A device the user trusts makes a new root key (so a new identity, box and vault key) and states the move with
//! an [`IdentityLink`]: the old identity names the new one, and the new one signs too, so a link proves that whoever
//! held the old root key chose the new identity, and that the new one agreed. The server re-pins the account to
//! the new identity on such a link; every space's membership log moves the account with a `Repin` entry that
//! carries the links (`membership::Action::Repin`).
//!
//! The devices the account keeps get the new root key with the link: an [`IdentityChange`] seals it to each one's
//! own box key (hybrid when its certificate lists an ML-KEM key), so a device that holds only the old root key (a
//! lost or revoked one) never sees the new one.
//!
//! Limits: whoever holds the old root key can make a link too; the server takes only the first, on the account's
//! sign-in, and refuses a link from an identity that isn't the pinned one. A device that takes the new root key
//! checks that the link starts at its own identity and that the key it opens is the link's new identity.
//!
//! **Starting fresh** (every device and the recovery code lost): no one can sign with the old identity, so there
//! is no link. The server re-pins the account on its sign-in alone and puts a [`ResetNotice`] in each of the
//! account's private spaces. Nothing in it is signed by the old identity, so members never act on it alone: they
//! show it as a key change, and an admin who confirms it re-adds the account's new card.

use serde::{Deserialize, Serialize};
use teisync_foundation::DeviceId;

use crate::CryptoError;
use crate::delivery::AccountCard;
use crate::keys::{AccountKeys, DeviceKeys, SignPublic, sig_serde, verify};
use crate::membership::{Log, ROLE_ADMIN};
use crate::prim::Secret32;
use crate::wrap::{Recipient, Wrap, open_wrap, seal_wrap};

/// The format of [`IdentityLink`] and [`IdentityChange`] this build writes (and the only one it reads).
const IDENTITY_V1: u8 = 1;
/// The most links a `Repin` entry carries (an account that changed its identity this many times before a space
/// heard of the first change is moved by an admin instead).
pub const MAX_CHAIN: usize = 8;
/// The most devices an [`IdentityChange`] hands the new root key to.
pub const MAX_KEPT_DEVICES: usize = 32;
/// What a [`ResetNotice`] starts with in a key log (it isn't a `KeyPayload`).
const RESET_TAG: &[u8] = b"teisync/v1/identity-reset\0";
/// What a [`RemovalRequest`] starts with in a key log (it isn't a `KeyPayload`).
const REMOVAL_TAG: &[u8] = b"teisync/v1/removal-request\0";

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct LinkBody {
    v: u8,
    old: SignPublic,
    new: SignPublic,
    created_ms: u64,
}

/// One identity change: the old identity names the new one, and both sign it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct IdentityLink {
    body: LinkBody,
    #[serde(with = "sig_serde")]
    old_sig: [u8; 64],
    #[serde(with = "sig_serde")]
    new_sig: [u8; 64],
}

impl IdentityLink {
    /// The link from `old` to `new`, made at `created_ms` (Unix milliseconds).
    pub fn new(old: &AccountKeys, new: &AccountKeys, created_ms: u64) -> Result<Self, CryptoError> {
        let body = LinkBody { v: IDENTITY_V1, old: old.identity_public(), new: new.identity_public(), created_ms };
        if body.old == body.new {
            return Err(CryptoError::Malformed("an identity link to the same identity"));
        }
        let bytes = Self::signed_bytes(&body)?;
        Ok(Self { old_sig: old.sign("identity-old", &bytes), new_sig: new.sign("identity-new", &bytes), body })
    }

    fn signed_bytes(body: &LinkBody) -> Result<Vec<u8>, CryptoError> {
        postcard::to_stdvec(body).map_err(|_| CryptoError::Malformed("identity link"))
    }

    /// Checks the format and both signatures.
    pub fn verify(&self) -> Result<(), CryptoError> {
        if self.body.v != IDENTITY_V1 {
            return Err(CryptoError::Malformed("identity link version"));
        }
        if self.body.old == self.body.new {
            return Err(CryptoError::Malformed("an identity link to the same identity"));
        }
        let bytes = Self::signed_bytes(&self.body)?;
        verify(&self.body.old, "identity-old", &bytes, &self.old_sig)?;
        verify(&self.body.new, "identity-new", &bytes, &self.new_sig)
    }

    /// The identity it moves from.
    pub fn old(&self) -> SignPublic {
        self.body.old
    }

    /// The identity it moves to.
    pub fn new_identity(&self) -> SignPublic {
        self.body.new
    }

    /// When it was made (Unix milliseconds, the device's clock).
    pub fn created_ms(&self) -> u64 {
        self.body.created_ms
    }

    /// The postcard bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        postcard::to_stdvec(self).map_err(|_| CryptoError::Malformed("identity link"))
    }

    /// Reads [`IdentityLink::to_bytes`] and checks it.
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let l: Self = postcard::from_bytes(b).map_err(|_| CryptoError::Malformed("identity link"))?;
        l.verify()?;
        Ok(l)
    }
}

/// The postcard bytes of a run of links (as a device keeps the ones it made).
pub fn chain_to_bytes(chain: &[IdentityLink]) -> Result<Vec<u8>, CryptoError> {
    postcard::to_stdvec(chain).map_err(|_| CryptoError::Malformed("identity chain"))
}

/// Reads [`chain_to_bytes`] and checks every link (not that they follow each other: see [`check_chain`]).
pub fn chain_from_bytes(b: &[u8]) -> Result<Vec<IdentityLink>, CryptoError> {
    let chain: Vec<IdentityLink> = postcard::from_bytes(b).map_err(|_| CryptoError::Malformed("identity chain"))?;
    chain.iter().try_for_each(IdentityLink::verify)?;
    Ok(chain)
}

/// Checks that `chain` is a run of verified links, each starting where the one before ended, at most
/// [`MAX_CHAIN`] long. Returns the first identity and the last.
pub fn check_chain(chain: &[IdentityLink]) -> Result<(SignPublic, SignPublic), CryptoError> {
    let (first, last) = match (chain.first(), chain.last()) {
        (Some(f), Some(l)) if chain.len() <= MAX_CHAIN => (f, l),
        _ => return Err(CryptoError::Chain("1 to 8 identity links")),
    };
    for l in chain {
        l.verify()?;
    }
    if chain.windows(2).any(|w| w[0].new_identity() != w[1].old()) {
        return Err(CryptoError::Chain("identity links that don't follow each other"));
    }
    Ok((first.old(), last.new_identity()))
}

/// The new root key sealed to one device the account keeps.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RootGrant {
    /// The device.
    pub device: DeviceId,
    /// The new root key, sealed to the device's own box key.
    pub wrap: Wrap,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct ChangeWire {
    v: u8,
    link: IdentityLink,
    grants: Vec<RootGrant>,
}

/// An identity change as the server keeps it: the [`IdentityLink`], and the new root key for each device the account
/// keeps.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IdentityChange {
    link: IdentityLink,
    grants: Vec<RootGrant>,
}

fn grant_ctx(device: DeviceId, new: &SignPublic) -> Vec<u8> {
    [device.as_bytes().as_slice(), &new.0].concat()
}

impl IdentityChange {
    /// Moves `old` to `new` at `created_ms`, handing the new root key to `keep` (each device's id and its box keys
    /// from its checked certificate; at most [`MAX_KEPT_DEVICES`]).
    pub fn new(
        old: &AccountKeys,
        new: &AccountKeys,
        keep: &[(DeviceId, Recipient)],
        created_ms: u64,
    ) -> Result<Self, CryptoError> {
        if keep.len() > MAX_KEPT_DEVICES {
            return Err(CryptoError::Malformed("too many devices to keep"));
        }
        let link = IdentityLink::new(old, new, created_ms)?;
        let to = new.identity_public();
        let grants = keep
            .iter()
            .map(|(device, r)| {
                Ok(RootGrant {
                    device: *device,
                    wrap: seal_wrap(r, "repin", &grant_ctx(*device, &to), new.root().expose())?,
                })
            })
            .collect::<Result<_, CryptoError>>()?;
        Ok(Self { link, grants })
    }

    /// The link.
    pub fn link(&self) -> &IdentityLink {
        &self.link
    }

    /// The devices it hands the new root key to.
    pub fn devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.grants.iter().map(|g| g.device)
    }

    /// Opens the new root key with this device's keys. `me` is the account this device holds now: the link must
    /// start at its identity, and the key must be the link's new identity.
    pub fn open(&self, me: &AccountKeys, device: DeviceId, keys: &DeviceKeys) -> Result<AccountKeys, CryptoError> {
        self.link.verify()?;
        if self.link.old() != me.identity_public() {
            return Err(CryptoError::Chain("an identity change of another identity"));
        }
        let g = self.grants.iter().find(|g| g.device == device).ok_or(CryptoError::Decrypt)?;
        let to = self.link.new_identity();
        let root = open_wrap(&keys.holder(), &g.wrap, "repin", &grant_ctx(device, &to), keys.public().pq.is_some())?;
        let arr = <[u8; 32]>::try_from(root.as_slice()).map_err(|_| CryptoError::Malformed("root key"))?;
        let new = AccountKeys::from_root(Secret32::from_bytes(arr));
        if new.identity_public() != to {
            return Err(CryptoError::Decrypt);
        }
        Ok(new)
    }

    /// The postcard bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let wire = ChangeWire { v: IDENTITY_V1, link: self.link.clone(), grants: self.grants.clone() };
        postcard::to_stdvec(&wire).map_err(|_| CryptoError::Malformed("identity change"))
    }

    /// Reads [`IdentityChange::to_bytes`] and checks the link (the grants open only on their devices).
    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let w: ChangeWire = postcard::from_bytes(b).map_err(|_| CryptoError::Malformed("identity change"))?;
        if w.v != IDENTITY_V1 {
            return Err(CryptoError::Malformed("identity change version"));
        }
        if w.grants.len() > MAX_KEPT_DEVICES {
            return Err(CryptoError::Malformed("too many devices to keep"));
        }
        w.link.verify()?;
        Ok(Self { link: w.link, grants: w.grants })
    }
}

/// The server's notice, in a private space's key log, that an account started fresh: it re-pinned the account
/// from `old` to the identity of `card` on the account's sign-in alone, as no device held the old root key. The old
/// identity signed nothing, so the notice proves only that the server says so: members show it, and an admin who
/// confirms it with the account's owner removes `old` and adds `card`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ResetNotice {
    /// The identity the space's log names.
    pub old: SignPublic,
    /// The account's new card (postcard bytes, signed by the new identity).
    pub card: Vec<u8>,
    /// When the server re-pinned the account (Unix milliseconds).
    pub created_ms: u64,
}

impl ResetNotice {
    /// The bytes stored in the key log.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let body = postcard::to_stdvec(self).map_err(|_| CryptoError::Malformed("reset notice"))?;
        Ok([RESET_TAG, &body].concat())
    }

    /// Reads [`ResetNotice::to_bytes`]; `None` for any other key event.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        postcard::from_bytes(b.strip_prefix(RESET_TAG)?).ok()
    }

    /// The new card, checked: its signature verifies and it names another identity than `old`.
    pub fn new_card(&self) -> Result<AccountCard, CryptoError> {
        let card = AccountCard::from_bytes(&self.card)?;
        if card.identity() == self.old {
            return Err(CryptoError::Chain("a reset to the same identity"));
        }
        Ok(card)
    }
}

/// The server's request, in a private space's key log, that the space's admins remove `accounts` from its signed log:
/// the app's backend removed or banned them in the server's member table, which ends delivery to them at once, but
/// only an admin's device can sign the `Remove` that starts a new epoch without them (#188). Unsigned: the server says
/// so, as the backend it trusts for membership did. The newest request of a space lists every account still waiting;
/// one is settled once an entry of the log from `at` on names it. Until then members seal nothing new there.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RemovalRequest {
    /// The identities the space's log names (members or invitees, never admins).
    pub accounts: Vec<SignPublic>,
    /// The log's length when the request was made.
    pub at: u64,
    /// When (Unix milliseconds).
    pub created_ms: u64,
}

impl RemovalRequest {
    /// The bytes stored in the key log.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let body = postcard::to_stdvec(self).map_err(|_| CryptoError::Malformed("removal request"))?;
        Ok([REMOVAL_TAG, &body].concat())
    }

    /// Reads [`RemovalRequest::to_bytes`]; `None` for any other key event.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        postcard::from_bytes(b.strip_prefix(REMOVAL_TAG)?).ok()
    }

    /// The accounts `log` hasn't settled: still a member or invitee, not an admin (only another admin removes one),
    /// and named by no entry from the request on (an admin removed it, or acted on it, since).
    pub fn waiting(&self, log: &Log) -> Vec<SignPublic> {
        let since = log.entries().get(usize::try_from(self.at).unwrap_or(usize::MAX)..).unwrap_or_default();
        self.accounts
            .iter()
            .filter(|a| {
                log.member(a).or_else(|| log.invitation(a)).is_some_and(|m| m.role != ROLE_ADMIN)
                    && !since.iter().any(|e| e.names(a))
            })
            .copied()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_removal_request_reads_back_and_is_no_other_event() {
        let account = AccountKeys::generate().unwrap().identity_public();
        let r = RemovalRequest { accounts: vec![account], at: 3, created_ms: 7 };
        let b = r.to_bytes().unwrap();
        assert_eq!(RemovalRequest::from_bytes(&b), Some(r));
        assert_eq!(ResetNotice::from_bytes(&b), None);
        assert_eq!(RemovalRequest::from_bytes(&b[1..]), None);
    }

    fn device() -> (DeviceId, DeviceKeys) {
        (DeviceId::new_random(), DeviceKeys::generate().unwrap())
    }

    fn to(keys: &DeviceKeys) -> Recipient {
        let p = keys.public();
        Recipient { boxk: p.boxk, pq: p.pq }
    }

    #[test]
    fn a_link_proves_both_ends_and_a_chain_must_follow_on() {
        let (a, b, c) =
            (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let ab = IdentityLink::new(&a, &b, 5).unwrap();
        let bc = IdentityLink::new(&b, &c, 6).unwrap();
        assert_eq!(IdentityLink::from_bytes(&ab.to_bytes().unwrap()).unwrap(), ab);
        assert_eq!((ab.old(), ab.new_identity(), ab.created_ms()), (a.identity_public(), b.identity_public(), 5));
        assert_eq!(check_chain(&[ab.clone(), bc.clone()]).unwrap(), (a.identity_public(), c.identity_public()));
        assert!(check_chain(&[bc.clone(), ab.clone()]).is_err(), "out of order");
        assert!(check_chain(&[]).is_err());
        assert!(check_chain(&vec![ab.clone(); MAX_CHAIN + 1]).is_err(), "too long");
        assert!(IdentityLink::new(&a, &a, 1).is_err(), "to itself");

        // Each end signs: neither can be swapped, and the signatures can't trade places.
        let mut forged = ab.clone();
        forged.body.new = c.identity_public();
        assert!(forged.verify().is_err());
        let mut swapped = ab.clone();
        std::mem::swap(&mut swapped.old_sig, &mut swapped.new_sig);
        assert!(swapped.verify().is_err());
        let mut future = ab.clone();
        future.body.v = 2;
        assert_eq!(future.verify().unwrap_err(), CryptoError::Malformed("identity link version"));
    }

    #[test]
    fn a_kept_device_opens_the_new_root_and_no_other_can() {
        let old = AccountKeys::generate().unwrap();
        let new = AccountKeys::generate().unwrap();
        let (d1, k1) = device();
        let (d2, k2) = (DeviceId::new_random(), DeviceKeys::generate().unwrap());
        let change = IdentityChange::new(&old, &new, &[(d1, to(&k1))], 9).unwrap();
        let back = IdentityChange::from_bytes(&change.to_bytes().unwrap()).unwrap();
        assert_eq!(back, change);
        assert_eq!(back.devices().collect::<Vec<_>>(), vec![d1]);
        let got = back.open(&old, d1, &k1).unwrap();
        assert_eq!(got.identity_public(), new.identity_public());
        assert_eq!(got.root(), new.root());
        // A device it doesn't keep, another device's keys, or another account's change: nothing opens.
        assert!(back.open(&old, d2, &k2).is_err());
        assert!(back.open(&old, d1, &k2).is_err());
        assert!(back.open(&new, d1, &k1).is_err(), "the change doesn't start at that identity");
        // A grant can't be moved to another device id.
        let mut moved = back.clone();
        moved.grants[0].device = d2;
        assert!(moved.open(&old, d2, &k1).is_err());
        assert!(IdentityChange::new(&old, &new, &vec![(d1, to(&k1)); MAX_KEPT_DEVICES + 1], 1).is_err());
    }

    #[test]
    fn a_reset_notice_reads_back_and_names_another_identity() {
        let (old, new) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
        let card = AccountCard::new(&new).unwrap().to_bytes().unwrap();
        let n = ResetNotice { old: old.identity_public(), card: card.clone(), created_ms: 5 };
        let b = n.to_bytes().unwrap();
        let back = ResetNotice::from_bytes(&b).unwrap();
        assert_eq!(back, n);
        assert_eq!(back.new_card().unwrap().identity(), new.identity_public());
        assert!(ResetNotice::from_bytes(&b[1..]).is_none(), "another key event");
        let same = ResetNotice { old: new.identity_public(), card, created_ms: 5 };
        assert!(same.new_card().is_err());
        let forged = ResetNotice { card: vec![1, 2, 3], ..n };
        assert!(forged.new_card().is_err());
    }
}
