//! What the outbox holds, for a person (sign-out: "3 changes not synced"), and dropping changes from it on request.

use teisync_foundation::{ChangeId, CollectionId, RecordId, SpaceId};
use teisync_merge::{ChangeSet, Op};

use crate::codec::dec;
use crate::store::{is_discarded, unpend};
use crate::{ChangeTags, Store, StoreError};

/// One change waiting in the outbox, as [`Store::pending_summary`] describes it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct PendingChange {
    /// The change, to pass to [`Store::discard_pending`]: not the id its write returned if it was refused and went
    /// again ([`Store::write`]).
    pub change_id: ChangeId,
    /// Its space.
    pub space: SpaceId,
    /// The named mutation that made it (`task.finish`), if one did.
    pub mutation: Option<String>,
    /// When it was written, in milliseconds since the Unix epoch (its stamp).
    pub written_ms: u64,
    /// What it touches, each once, in the order its ops first touch them.
    pub touches: Vec<PendingTouch>,
}

/// A record, kv entry or series a pending change writes.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct PendingTouch {
    /// The collection's name; `#<id>` for a collection this schema doesn't know.
    pub collection: String,
    /// What in the collection.
    pub target: PendingTarget,
}

/// What a pending change writes in a collection.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum PendingTarget {
    /// A record (a table or append record; a series chunk names its parent record).
    Record(RecordId),
    /// A kv entry, by key.
    Key(Vec<u8>),
    /// A whole series deleted, by parent record.
    Series(RecordId),
}

impl Store {
    /// The changes waiting in the outbox, in the order they were written, each with what it touches, so an app can
    /// say "3 changes not synced" and list them before sign-out.
    pub fn pending_summary(&self) -> Result<Vec<PendingChange>, StoreError> {
        Ok(self.outbox()?.iter().map(|cs| self.describe(cs)).collect())
    }

    /// How many changes wait in the outbox (as many as [`Store::pending_summary`] lists).
    pub fn pending_count(&self) -> Result<usize, StoreError> {
        Ok(self.outbox()?.len())
    }

    /// Whether writes of `space` wait for the server. One discarded since doesn't count: the empty change that keeps its
    /// turn ([`Store::discard_pending`]) holds nothing of it.
    pub fn writes_wait(&self, space: SpaceId) -> Result<bool, StoreError> {
        Ok(self.pending_within(space, usize::MAX, usize::MAX)?.iter().any(|cs| !is_discarded(cs)))
    }

    /// Discards pending changes and undoes them here: what they touched goes back to the confirmed state plus the
    /// changes still pending. Each keeps its turn in the upload order as an empty change, so the ones after it
    /// still go. Ids that aren't pending (already synced, refused, discarded, or unknown) are skipped, so take them
    /// from the newest list: a write that went again after a refusal has a new id. Returns what changed, for live
    /// queries.
    ///
    /// A change already on its way to the server may still be accepted there, and then comes back with the
    /// stream: stop syncing before discarding to be sure. Discarding a create while a later pending change still
    /// edits the record leaves the record with just those edits.
    pub fn discard_pending(&mut self, changes: &[ChangeId]) -> Result<ChangeTags, StoreError> {
        let tx = self.conn.transaction()?;
        let mut tags = ChangeTags::default();
        for &change in changes {
            if let Some((_, t)) = unpend(&tx, &self.schema, change, true)? {
                tags.merge(t);
                tags.outbox = true;
            }
        }
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }

    /// The outbox in write order, without the changes already discarded (they only keep their turn).
    fn outbox(&self) -> Result<Vec<ChangeSet>, StoreError> {
        let mut st = self.conn.prepare_cached("SELECT body FROM _ts_outbox ORDER BY n")?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for b in rows {
            let cs: ChangeSet = dec(&b?)?;
            if !is_discarded(&cs) {
                out.push(cs);
            }
        }
        Ok(out)
    }

    fn describe(&self, cs: &ChangeSet) -> PendingChange {
        let mut touches: Vec<PendingTouch> = Vec::new();
        for op in &cs.ops {
            let target = match op {
                Op::KvPut { key, .. } | Op::KvDel { key, .. } => PendingTarget::Key(key.clone()),
                Op::DeleteSeries { parent, .. } => PendingTarget::Series(*parent),
                _ => match op.series_chunk() {
                    Some((key, _)) => PendingTarget::Record(key.parent),
                    None => match op.record() {
                        Some(id) => PendingTarget::Record(id),
                        None => continue,
                    },
                },
            };
            let touch = PendingTouch { collection: self.collection_name(op.collection()), target };
            if !touches.contains(&touch) {
                touches.push(touch);
            }
        }
        PendingChange {
            change_id: cs.change_id,
            space: cs.space_id,
            mutation: cs.mutation.as_ref().map(|m| m.name.clone()),
            written_ms: cs.hlc.ms(),
            touches,
        }
    }

    fn collection_name(&self, coll: CollectionId) -> String {
        self.schema.by_id(coll).map_or_else(|| format!("#{}", coll.0), |c| c.name.clone())
    }
}
