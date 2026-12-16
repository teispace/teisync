//! The record limits the app's backend sets on a readable or server space (design §8.3): the most live records a
//! collection may hold, as its plan allows. A change that would take a collection past its limit is refused for
//! good with `quota` and a message starting `limit_reached`; a change that removes records, or keeps the count where
//! it is, always goes through, even when a lowered limit is already passed.

use std::collections::BTreeMap;

use teisync_foundation::CollectionId;
use teisync_merge::{ChangeSet, Record};
use teisync_schema::Schema;
use teisync_storage::{RecordKey, SpaceLimits, SpaceWrite};

use crate::CoreError;
use crate::materialise::{apply, load, record_op};

/// One push's view of its limited collections: each one's limit and live count, and the touched records as the
/// changes admitted so far leave them.
pub(crate) struct RecordLimits<'s> {
    schema: &'s Schema,
    /// Per limited collection the push touches: (limit, live records).
    counts: BTreeMap<CollectionId, (u64, u64)>,
    /// The touched records of limited collections; `None` while there is none.
    records: BTreeMap<RecordKey, Option<Record>>,
}

impl<'s> RecordLimits<'s> {
    /// Reads what `changes` need to be judged against `limits`: `None` when they touch no limited collection.
    pub(crate) async fn load<'c, W: SpaceWrite + Send>(
        w: &mut W,
        schema: &'s Schema,
        limits: &SpaceLimits,
        changes: impl IntoIterator<Item = &'c ChangeSet>,
    ) -> Result<Option<Self>, CoreError> {
        if limits.records.is_empty() {
            return Ok(None);
        }
        let keys: Vec<RecordKey> = changes
            .into_iter()
            .flat_map(|cs| &cs.ops)
            .filter_map(record_op)
            .filter(|k| limits.records.contains_key(&k.coll))
            .collect();
        if keys.is_empty() {
            return Ok(None);
        }
        let mut counts = BTreeMap::new();
        for key in &keys {
            if !counts.contains_key(&key.coll)
                && let Some(&limit) = limits.records.get(&key.coll)
            {
                counts.insert(key.coll, (limit, w.live_records(key.coll).await?));
            }
        }
        Ok(Some(Self { schema, counts, records: load(w, keys).await? }))
    }

    /// Admits `cs` if no limited collection ends up past its limit and more full than before; otherwise says
    /// which limit it reached, and nothing changes.
    pub(crate) fn admit(&mut self, cs: &ChangeSet) -> Result<(), String> {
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
        for (coll, d) in &delta {
            let Some(&(limit, live)) = self.counts.get(coll) else { continue };
            if *d > 0 && live.saturating_add(d.unsigned_abs()) > limit {
                let name = self.schema.by_id(*coll).map_or_else(|| coll.0.to_string(), |c| c.name.clone());
                return Err(format!("limit_reached: {name} holds {live} of {limit} records"));
            }
        }
        for (coll, d) in delta {
            if let Some((_, live)) = self.counts.get_mut(&coll) {
                *live =
                    if d >= 0 { live.saturating_add(d.unsigned_abs()) } else { live.saturating_sub(d.unsigned_abs()) };
            }
        }
        for (key, rec) in next {
            self.records.insert(key, Some(rec));
        }
        Ok(())
    }
}
