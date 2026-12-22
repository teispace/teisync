//! What a device holds of a private space's rules policies (design §7.3, §14.1 Rules), and the policies an admin's
//! device signs.
//!
//! A device takes a policy only from an admin of the space by its log, with a number above every one it holds and a
//! minimum not below the one it holds, so neither goes back down. Per epoch it keeps the newest policy's number,
//! the schema version it was made from and a digest of what it lists; that is all an admin's device needs to tell
//! whether an epoch still needs one, or one made from newer rules.

use std::collections::BTreeMap;

use teisync_crypto::keys::EpochKey;
use teisync_crypto::policy::{PolicyWrite, writes_digest};
use teisync_foundation::SpaceId;
use teisync_schema::Schema;

/// The most policies one batch carries (an admin's device fills in older epochs a batch at a time).
pub(crate) const MAX_POLICY_BATCH: usize = 16;
/// The most epochs a device remembers a policy of, per space; the oldest go first.
const MAX_EPOCHS: usize = 4096;

/// One epoch's newest policy, as a device keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EpochPolicy {
    /// Its number in the space.
    pub version: u64,
    /// The schema version it was made from.
    pub rules: u32,
    /// [`writes_digest`] of what it lists.
    pub digest: [u8; 16],
}

/// A space's policies, as a device holds them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SpacePolicy {
    /// The highest number taken.
    pub version: u64,
    /// The minimum rules version: the highest taken.
    pub min_rules: u32,
    /// By epoch.
    pub epochs: BTreeMap<u32, EpochPolicy>,
}

impl SpacePolicy {
    /// Takes a policy the keyring checked.
    pub(crate) fn take(&mut self, p: &teisync_crypto::policy::Policy) {
        self.version = self.version.max(p.version());
        self.min_rules = self.min_rules.max(p.min_rules());
        self.epochs
            .insert(p.epoch(), EpochPolicy { version: p.version(), rules: p.rules(), digest: p.writes_digest() });
        while self.epochs.len() > MAX_EPOCHS {
            self.epochs.pop_first();
        }
    }
}

/// The collections a policy of `key`'s epoch lists for a space of `kind`: those fewer roles may write than the
/// kind's `write_roles`, blinded under the epoch.
pub(crate) fn writes_for(schema: &Schema, kind: &str, key: &EpochKey) -> Vec<PolicyWrite> {
    schema
        .kind_rules(Some(kind))
        .restricted_collections()
        .into_iter()
        .map(|(name, roles)| PolicyWrite { collection: key.blind(name), roles })
        .collect()
}

/// Whether an admin's device on `schema` owes `epoch` a policy listing `writes`: it has none and there is something
/// to list, or its policy was made from older rules and lists something else. The current epoch also takes one that
/// raises the space's minimum (`raise`).
pub(crate) fn owed(held: Option<&EpochPolicy>, writes: &[PolicyWrite], schema_version: u32, raise: bool) -> bool {
    raise
        || match held {
            None => !writes.is_empty(),
            Some(h) => schema_version > h.rules && h.digest != writes_digest(writes),
        }
}

/// The stored form: per space, its id, number and minimum, the count of epochs, then each epoch's entry.
pub(crate) fn to_bytes(all: &BTreeMap<SpaceId, SpacePolicy>) -> Vec<u8> {
    let mut out = Vec::new();
    for (space, p) in all {
        out.extend_from_slice(space.as_bytes());
        out.extend_from_slice(&p.version.to_be_bytes());
        out.extend_from_slice(&p.min_rules.to_be_bytes());
        out.extend_from_slice(&u32::try_from(p.epochs.len()).unwrap_or(u32::MAX).to_be_bytes());
        for (epoch, e) in &p.epochs {
            out.extend_from_slice(&epoch.to_be_bytes());
            out.extend_from_slice(&e.version.to_be_bytes());
            out.extend_from_slice(&e.rules.to_be_bytes());
            out.extend_from_slice(&e.digest);
        }
    }
    out
}

/// Reads [`to_bytes`]; `None` when the bytes don't read.
pub(crate) fn from_bytes(mut b: &[u8]) -> Option<BTreeMap<SpaceId, SpacePolicy>> {
    fn take<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
        let (head, rest) = b.split_first_chunk::<N>()?;
        *b = rest;
        Some(*head)
    }
    let mut out = BTreeMap::new();
    while !b.is_empty() {
        let space = SpaceId::from_bytes(take::<16>(&mut b)?);
        let version = u64::from_be_bytes(take(&mut b)?);
        let min_rules = u32::from_be_bytes(take(&mut b)?);
        let n = u32::from_be_bytes(take(&mut b)?);
        let mut epochs = BTreeMap::new();
        for _ in 0..n {
            let epoch = u32::from_be_bytes(take(&mut b)?);
            let version = u64::from_be_bytes(take(&mut b)?);
            let rules = u32::from_be_bytes(take(&mut b)?);
            epochs.insert(epoch, EpochPolicy { version, rules, digest: take(&mut b)? });
        }
        out.insert(space, SpacePolicy { version, min_rules, epochs });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn held_policies_round_trip_and_only_newer_rules_replace_an_epochs() {
        let mut all = BTreeMap::new();
        let p = SpacePolicy {
            version: 7,
            min_rules: 2,
            epochs: BTreeMap::from([(0, EpochPolicy { version: 3, rules: 2, digest: [1; 16] })]),
        };
        all.insert(SpaceId::new_v7(1), p);
        all.insert(SpaceId::new_v7(2), SpacePolicy::default());
        assert_eq!(from_bytes(&to_bytes(&all)).unwrap(), all);
        assert!(from_bytes(&to_bytes(&all)[..30]).is_none());

        let key = EpochKey::generate(SpaceId::new_v7(1), 0).unwrap();
        let writes = vec![PolicyWrite { collection: key.blind("service"), roles: vec![4] }];
        let held = EpochPolicy { version: 1, rules: 2, digest: writes_digest(&writes) };
        assert!(owed(None, &writes, 2, false), "an epoch without one");
        assert!(!owed(None, &[], 2, false), "nothing to list");
        assert!(owed(None, &[], 2, true), "but a minimum to raise");
        assert!(!owed(Some(&held), &writes, 3, false), "the same list");
        assert!(!owed(Some(&held), &[], 2, false), "another list from the same rules version: no ping-pong");
        assert!(owed(Some(&held), &[], 3, false), "newer rules");
        assert!(!owed(Some(&held), &[], 1, false), "older rules never replace newer");
    }
}
