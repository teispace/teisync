//! The record limits the app's backend sets (design §8.3): the most live records a collection may hold in a readable
//! or server space, and across every space that counts toward an account, as its plan allows. A change that would
//! take a collection past either limit is refused for good with `quota` and a message starting `limit_reached`; a
//! change that removes records, or keeps the count where it is, always goes through, even when a lowered limit is
//! already passed.

use std::collections::BTreeMap;

use teisync_foundation::CollectionId;
use teisync_merge::{ChangeSet, Record};
use teisync_schema::Schema;
use teisync_storage::{AccountHold, RecordKey, SpaceLimits, SpaceWrite};

use crate::materialise::{apply, record_op};
use crate::stored::Stored;
use crate::{CoreError, PlanLimit};

/// One collection's limits, each with what it holds now: (limit, live records).
#[derive(Clone, Copy, Default)]
struct Caps {
    /// In this space.
    space: Option<(u64, u64)>,
    /// Across the account's spaces.
    account: Option<(u64, u64)>,
}

/// One push's view of its limited collections: each one's limits and live counts, and the touched records as the
/// changes admitted so far leave them.
pub(crate) struct RecordLimits<'s> {
    schema: &'s Schema,
    /// Per limited collection the push touches.
    counts: BTreeMap<CollectionId, Caps>,
    /// The outlines of the touched records of limited collections; `None` while there is none.
    records: BTreeMap<RecordKey, Option<Record>>,
}

impl<'s> RecordLimits<'s> {
    /// Reads what `changes` need to be judged against the space's `limits` and its `account`'s: `None` when they
    /// touch no limited collection.
    pub(crate) async fn load<'c, W: SpaceWrite + Send>(
        w: &mut W,
        stored: &mut Stored,
        schema: &'s Schema,
        limits: &SpaceLimits,
        account: Option<&AccountHold>,
        changes: impl IntoIterator<Item = &'c ChangeSet>,
    ) -> Result<Option<Self>, CoreError> {
        let of_account = account.map(|h| &h.limits.records).filter(|r| !r.is_empty());
        if limits.records.is_empty() && of_account.is_none() {
            return Ok(None);
        }
        let limited =
            |c: &CollectionId| limits.records.contains_key(c) || of_account.is_some_and(|r| r.contains_key(c));
        let keys: Vec<RecordKey> =
            changes.into_iter().flat_map(|cs| &cs.ops).filter_map(record_op).filter(|k| limited(&k.coll)).collect();
        if keys.is_empty() {
            return Ok(None);
        }
        let mut counts = BTreeMap::new();
        for key in &keys {
            if counts.contains_key(&key.coll) {
                continue;
            }
            let mut caps = Caps::default();
            if let Some(&limit) = limits.records.get(&key.coll) {
                caps.space = Some((limit, w.live_records(key.coll).await?));
            }
            if let (Some(h), Some(&limit)) = (account, of_account.and_then(|r| r.get(&key.coll))) {
                caps.account = Some((limit, h.usage.records.get(&key.coll).copied().unwrap_or(0)));
            }
            counts.insert(key.coll, caps);
        }
        Ok(Some(Self { schema, counts, records: stored.outlines(w, keys).await? }))
    }

    /// Admits `cs` if no limited collection ends up past a limit and more full than before; otherwise says which
    /// limit it reached, and nothing changes.
    pub(crate) fn admit(&mut self, cs: &ChangeSet) -> Result<(), (PlanLimit, String)> {
        let mut next: BTreeMap<RecordKey, Record> = cs
            .ops
            .iter()
            .filter_map(record_op)
            .filter_map(|k| self.records.get(&k).map(|r| (k, r.clone().unwrap_or_else(|| Record::new(k.coll, k.rec)))))
            .collect();
        if next.is_empty() {
            return Ok(());
        }
        apply(self.schema, &mut next, cs);
        let mut delta: BTreeMap<CollectionId, i64> = BTreeMap::new();
        for (key, after) in &next {
            let was = self.records.get(key).and_then(Option::as_ref).is_some_and(|r| !r.is_deleted());
            *delta.entry(key.coll).or_default() += i64::from(!after.is_deleted()) - i64::from(was);
        }
        let past = |cap: Option<(u64, u64)>, d: i64| {
            cap.filter(|&(limit, live)| live.saturating_add(d.unsigned_abs()) > limit)
        };
        for (coll, d) in &delta {
            let Some(caps) = self.counts.get(coll).filter(|_| *d > 0) else { continue };
            let name = || self.schema.by_id(*coll).map_or_else(|| coll.0.to_string(), |c| c.name.clone());
            if let Some((limit, live)) = past(caps.space, *d) {
                let why = format!("limit_reached: {} holds {live} of {limit} records", name());
                return Err((PlanLimit { scope: "space", limit: "records" }, why));
            }
            if let Some((limit, live)) = past(caps.account, *d) {
                let why = format!("limit_reached: the account's spaces hold {live} of {limit} {} records", name());
                return Err((PlanLimit { scope: "account", limit: "records" }, why));
            }
        }
        let moved = |live: u64, d: i64| {
            if d >= 0 { live.saturating_add(d.unsigned_abs()) } else { live.saturating_sub(d.unsigned_abs()) }
        };
        for (coll, d) in delta {
            if let Some(caps) = self.counts.get_mut(&coll) {
                for (_, live) in caps.space.iter_mut().chain(caps.account.iter_mut()) {
                    *live = moved(*live, d);
                }
            }
        }
        for (key, rec) in next {
            self.records.insert(key, Some(rec));
        }
        Ok(())
    }
}
