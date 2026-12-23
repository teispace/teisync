//! A private space's rules policy (design §7.3, §14.1 Rules): what the server may enforce of the space kind's rules
//! without reading a change.
//!
//! A sealed change's header names its collection blinded with the epoch key ([`EpochKey::blind`]), so a server can
//! tell collections apart within an epoch but can't read their names. An admin of the space signs, per epoch, the
//! collections whose writers are fewer than the kind's `write_roles`, blinded under that epoch, with the roles that
//! may write each. The server refuses a sealed change under that epoch whose author's role isn't listed for its
//! header's collection; members' devices still check every op against the full rules.
//!
//! A policy also carries the space's **minimum rules version** (`min_rules`, a schema `version`): the server refuses
//! pushes to the space from sessions whose schema is older, and a device whose schema is older neither seals nor
//! opens there. Policies are numbered (`version`) across the space: members and the server take one only when its
//! number is above every one they hold and its minimum isn't lower, so neither can go back down.
//!
//! It travels as a key event (`KeyPayload::Policy`, a new wire tag): it is not part of the membership log's hash chain,
//! and devices that don't know it skip it, so their logs keep verifying.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use teisync_foundation::SpaceId;

use crate::CryptoError;
use crate::keys::{AccountKeys, SignPublic, sig_serde, verify};

/// The most collections a policy lists (it must fit a 3 KiB key event).
pub const MAX_POLICY_COLLECTIONS: usize = 128;
/// The most roles listed for one collection.
pub const MAX_POLICY_ROLES: usize = 32;

/// One collection a policy restricts: its name blinded under the policy's epoch, and the roles that may write it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PolicyWrite {
    /// `EpochKey::blind(name)` under the policy's epoch: what sealed headers of that epoch carry.
    pub collection: [u8; 16],
    /// The roles that may write it (sorted, once each). Empty: nobody.
    pub roles: Vec<u16>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct Body {
    space: SpaceId,
    version: u64,
    epoch: u32,
    rules: u32,
    min_rules: u32,
    writes: Vec<PolicyWrite>,
    author: SignPublic,
}

/// A private space's rules policy for one epoch, signed by an admin of the space.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Policy {
    body: Body,
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

/// What a policy says, to sign ([`Policy::new`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PolicyTerms {
    /// The space.
    pub space: SpaceId,
    /// Its number in the space: above every earlier one.
    pub version: u64,
    /// The epoch its blinded collections are blinded under.
    pub epoch: u32,
    /// The schema version of the rules it was made from (the signer's).
    pub rules: u32,
    /// The oldest schema version that may seal or open in the space.
    pub min_rules: u32,
    /// The collections it restricts.
    pub writes: Vec<PolicyWrite>,
}

fn body_bytes(b: &Body) -> Result<Vec<u8>, CryptoError> {
    postcard::to_stdvec(b).map_err(|_| CryptoError::Malformed("rules policy"))
}

/// Sorted by collection, once each, roles sorted and once each, within the bounds.
fn canonical(writes: &[PolicyWrite]) -> bool {
    writes.len() <= MAX_POLICY_COLLECTIONS
        && writes.windows(2).all(|w| w[0].collection < w[1].collection)
        && writes.iter().all(|w| w.roles.len() <= MAX_POLICY_ROLES && w.roles.windows(2).all(|r| r[0] < r[1]))
}

impl Policy {
    /// Signs `terms` as `author` (an admin of the space). The writes are sorted here; more than
    /// [`MAX_POLICY_COLLECTIONS`] collections, or more than [`MAX_POLICY_ROLES`] roles for one, is refused.
    pub fn new(author: &AccountKeys, terms: PolicyTerms) -> Result<Self, CryptoError> {
        let writes = sorted(terms.writes);
        if !canonical(&writes) {
            return Err(CryptoError::Malformed("rules policy: too many collections or roles"));
        }
        let body = Body {
            space: terms.space,
            version: terms.version,
            epoch: terms.epoch,
            rules: terms.rules,
            min_rules: terms.min_rules,
            writes,
            author: author.identity_public(),
        };
        Ok(Self { sig: author.sign("rules-policy", &body_bytes(&body)?), body })
    }

    /// Checks the author's signature, and that the list is in its one canonical form.
    pub fn verify(&self) -> Result<(), CryptoError> {
        if !canonical(&self.body.writes) {
            return Err(CryptoError::Malformed("rules policy"));
        }
        verify(&self.body.author, "rules-policy", &body_bytes(&self.body)?, &self.sig)
    }

    /// The space.
    pub fn space(&self) -> SpaceId {
        self.body.space
    }

    /// Its number in the space.
    pub fn version(&self) -> u64 {
        self.body.version
    }

    /// The epoch its collections are blinded under.
    pub fn epoch(&self) -> u32 {
        self.body.epoch
    }

    /// The schema version of the rules it was made from.
    pub fn rules(&self) -> u32 {
        self.body.rules
    }

    /// The oldest schema version that may seal or open in the space.
    pub fn min_rules(&self) -> u32 {
        self.body.min_rules
    }

    /// The collections it restricts, sorted by blinded name.
    pub fn writes(&self) -> &[PolicyWrite] {
        &self.body.writes
    }

    /// The roles that may write the collection a sealed header names (`blinded`), or `None` when the policy doesn't
    /// restrict it (then the kind's `write_roles` decide).
    pub fn roles_for(&self, blinded: &[u8; 16]) -> Option<&[u16]> {
        let w = &self.body.writes;
        w.binary_search_by(|x| x.collection.cmp(blinded)).ok().map(|i| w[i].roles.as_slice())
    }

    /// Who signed it.
    pub fn author(&self) -> SignPublic {
        self.body.author
    }

    /// A digest of what it restricts (16 bytes of SHA-256 over the canonical list), to tell whether two policies of
    /// one epoch say the same.
    pub fn writes_digest(&self) -> [u8; 16] {
        writes_digest(&self.body.writes)
    }
}

/// The list in its canonical form: by collection, once each (the first kept), roles sorted and once each.
fn sorted(mut writes: Vec<PolicyWrite>) -> Vec<PolicyWrite> {
    for w in &mut writes {
        w.roles.sort_unstable();
        w.roles.dedup();
    }
    writes.sort_by_key(|w| w.collection);
    writes.dedup_by(|a, b| a.collection == b.collection);
    writes
}

/// [`Policy::writes_digest`] of a list as [`Policy::new`] would sort it.
pub fn writes_digest(writes: &[PolicyWrite]) -> [u8; 16] {
    let bytes = postcard::to_stdvec(&sorted(writes.to_vec())).unwrap_or_default();
    let mut out = [0; 16];
    out.copy_from_slice(&Sha256::digest(bytes)[..16]);
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::delivery::KeyPayload;
    use crate::keys::EpochKey;

    fn terms(space: SpaceId, key: &EpochKey) -> PolicyTerms {
        PolicyTerms {
            space,
            version: 3,
            epoch: key.epoch,
            rules: 2,
            min_rules: 2,
            writes: vec![
                PolicyWrite { collection: key.blind("service"), roles: vec![4, 4] },
                PolicyWrite { collection: key.blind("bike"), roles: vec![4, 1] },
            ],
        }
    }

    #[test]
    fn a_policy_is_signed_canonical_and_round_trips_as_a_key_event() {
        let alice = AccountKeys::generate().unwrap();
        let space = SpaceId::new_v7(1);
        let key = EpochKey::generate(space, 5).unwrap();
        let p = Policy::new(&alice, terms(space, &key)).unwrap();
        p.verify().unwrap();
        assert_eq!(
            (p.space(), p.version(), p.epoch(), p.rules(), p.min_rules(), p.author()),
            (space, 3, 5, 2, 2, alice.identity_public())
        );
        assert_eq!(p.roles_for(&key.blind("service")), Some([4].as_slice()), "sorted, once each");
        assert_eq!(p.roles_for(&key.blind("bike")), Some([1, 4].as_slice()));
        assert_eq!(p.roles_for(&key.blind("note")), None, "not restricted: write_roles decide");
        // Another epoch blinds the same names apart: a policy speaks for its own epoch only.
        assert_eq!(p.roles_for(&EpochKey::generate(space, 6).unwrap().blind("service")), None);
        assert_eq!(p.writes_digest(), writes_digest(&terms(space, &key).writes));

        let bytes = KeyPayload::Policy(p.clone()).to_bytes().unwrap();
        assert_eq!(KeyPayload::from_bytes(&bytes).unwrap(), KeyPayload::Policy(p.clone()));
        assert_eq!(KeyPayload::Policy(p.clone()).epoch(), 5);
        // A new wire tag after the others: the earlier kinds keep their bytes.
        assert_eq!(bytes[0], 6);

        // Any change breaks the signature, including a lower minimum or another list.
        let mut lower = p.clone();
        lower.body.min_rules = 1;
        assert_eq!(lower.verify().unwrap_err(), CryptoError::Signature);
        let mut wider = p.clone();
        wider.body.writes[0].roles.push(9);
        assert_eq!(wider.verify().unwrap_err(), CryptoError::Signature);
        let mut shuffled = p.clone();
        shuffled.body.writes.reverse();
        assert!(shuffled.verify().is_err(), "one canonical form");

        // The size the 3 KiB key event limit allows.
        let many = PolicyTerms {
            writes: (0..MAX_POLICY_COLLECTIONS)
                .map(|i| PolicyWrite { collection: key.blind(&format!("c{i}")), roles: vec![1, 2, 4] })
                .collect(),
            ..terms(space, &key)
        };
        let big = KeyPayload::Policy(Policy::new(&alice, many.clone()).unwrap()).to_bytes().unwrap();
        assert!(big.len() <= 3072, "{}", big.len());
        let mut too_many = many;
        too_many.writes.push(PolicyWrite { collection: [0xff; 16], roles: vec![1] });
        assert!(Policy::new(&alice, too_many).is_err());
    }
}
