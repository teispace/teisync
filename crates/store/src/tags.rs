//! What a commit changed, for live queries.

use std::collections::{BTreeMap, BTreeSet};

use teisync_foundation::{ChangeId, CollectionId, RecordId, SpaceId};

/// The records and kv collections one commit changed.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ChangeTags {
    /// Changed records by space and collection.
    pub records: BTreeMap<(SpaceId, CollectionId), BTreeSet<RecordId>>,
    /// kv collections with changed entries, by space.
    pub kv: BTreeSet<(SpaceId, CollectionId)>,
    /// Spaces the account lost access to, whose data this device just dropped ([`crate::Store::left_spaces`]). Their
    /// records are in `records` and `kv` too, so views showing them refresh.
    pub left: BTreeSet<SpaceId>,
    /// This device's changes that lost a `first_wins` claim to an earlier one in the server's order
    /// ([`crate::Store::lost_claims`]).
    pub lost_claims: BTreeSet<ChangeId>,
    /// What waits to reach the server moved: a change entered or left the outbox (written, taken by the server,
    /// refused, discarded) or "Couldn't sync", or a file upload was queued or finished. A sync-status view reads
    /// again; views of data needn't.
    pub outbox: bool,
}

impl ChangeTags {
    /// Whether nothing changed.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
            && self.kv.is_empty()
            && self.left.is_empty()
            && self.lost_claims.is_empty()
            && !self.outbox
    }

    /// Whether only what waits to reach the server moved ([`ChangeTags::outbox`]), no data.
    pub fn outbox_only(&self) -> bool {
        self.outbox
            && self.records.is_empty()
            && self.kv.is_empty()
            && self.left.is_empty()
            && self.lost_claims.is_empty()
    }

    /// Whether a collection of a space changed (a watched list re-runs when this is true).
    pub fn touches(&self, space: SpaceId, coll: CollectionId) -> bool {
        self.records.contains_key(&(space, coll)) || self.kv.contains(&(space, coll))
    }

    pub(crate) fn record(&mut self, space: SpaceId, coll: CollectionId, rec: RecordId) {
        self.records.entry((space, coll)).or_default().insert(rec);
    }

    pub(crate) fn merge(&mut self, other: Self) {
        for (k, v) in other.records {
            self.records.entry(k).or_default().extend(v);
        }
        self.kv.extend(other.kv);
        self.left.extend(other.left);
        self.lost_claims.extend(other.lost_claims);
        self.outbox |= other.outbox;
    }
}
