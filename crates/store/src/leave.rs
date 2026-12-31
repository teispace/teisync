//! Leaving a space with one's own records (#156; design §4.6, §14.1 G1): the records a member created move to
//! another space, a chunk at a time, before the member leaves.
//!
//! Each record becomes a create in the target with the same id and its current values (a record the target already
//! has from an earlier try gets the values it lacks, the difference of each counter, and comes out of Trash), and a
//! `Move` tombstone in the
//! source that names the target. Other members' edits go with the values as merged; the history stays in the
//! source's log. The two halves are separate local transactions ([`Store::copy_records`], then
//! [`Store::mark_moved`], which marks only records whose copy is live in the target), so the SDK can wait for the
//! server to take the copies before the source lets go; a crash between them leaves records in both, and moving
//! again finishes the job without writing them twice.
//!
//! What moves: live records of table collections and plain append collections that sync, whose `created_by`
//! ([`crate::Row::created_by`]) is the leaver. Key-value entries have no author and stay, and so do series chunks
//! (they live in the log of the space they were written in). Only what this device holds can move: in a space that
//! syncs by rules, records it doesn't hold stay. Files stay held by the source alone: a moved record names the same
//! file, which only members of a space that holds it can download (design §9), and nothing commits it to the target
//! yet.

use std::collections::BTreeSet;

use teisync_foundation::{CollectionId, FieldTag, RecordId, SpaceId, Value};
use teisync_merge::{FieldState, Op, Record};
use teisync_schema::{Collection, CollectionKind, sqlite};

use crate::authors::{Author, Authors};
use crate::import::merge_ops;
use crate::split::strict_target;
use crate::store::load_visible;
use crate::{Store, StoreError};

/// The mutation the changes of a move carry (for audit; the ops stand).
pub const LEAVE_MUTATION: &str = "space.leave_with";

/// How many records one change of a move carries by default.
pub const LEAVE_CHUNK: usize = 200;

/// A record of a space, by collection name and id.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RecordRef {
    /// The collection.
    pub collection: String,
    /// The record.
    pub id: RecordId,
}

impl Store {
    /// The live records of `space` that `author` created, as this device knows them (table and plain append
    /// collections that sync, collection by collection, in creation order).
    pub fn records_created_by(&self, space: SpaceId, author: Author) -> Result<Vec<RecordRef>, StoreError> {
        let mut authors = Authors::new(self)?;
        let mut colls: Vec<_> = self
            .schema
            .collections
            .values()
            .filter(|c| {
                c.sync && (c.kind == CollectionKind::Table || (c.kind == CollectionKind::Append && c.parent.is_none()))
            })
            .collect();
        colls.sort_by_key(|c| c.id);
        let mut out = Vec::new();
        for c in colls {
            let mut st = self.conn.prepare_cached(&format!(
                "SELECT _meta FROM {} WHERE _space = ?1 AND _deleted = 0 ORDER BY _created_hlc, id",
                sqlite::table_name(c)
            ))?;
            let rows = st.query_map([space.as_bytes()], |r| r.get::<_, Option<Vec<u8>>>(0))?;
            for meta in rows {
                let Some(meta) = meta? else { continue };
                let rec: Record = crate::codec::dec(&meta)?;
                if authors.of_record(space, &rec)?.0 == Some(author) {
                    out.push(RecordRef { collection: c.name.clone(), id: rec.id });
                }
            }
        }
        Ok(out)
    }

    /// Moves `records` from `from` to `to` (see the module docs): [`Store::copy_records`], then
    /// [`Store::mark_moved`]. Returns how many moved. It doesn't wait for a server: should one refuse the copies
    /// ([`Store::couldnt_sync`]), the records are live in neither space. Where that can happen, copy them, mark them
    /// once [`Store::pending`] of `to` is empty and nothing was refused, as the SDK's `leave_with` does.
    pub fn move_records(&mut self, from: SpaceId, to: SpaceId, records: &[RecordRef]) -> Result<usize, StoreError> {
        self.copy_records(from, to, records)?;
        self.mark_moved(from, to, records)
    }

    /// The first half of a move: one change in `to` that creates `records` there with their values in `from` (or brings
    /// `to`'s copy up to them). Records no longer live in `from` are skipped. Returns how many it wrote. Past
    /// [`teisync_merge::MAX_CHANGE_OPS`] ops, or more bytes than a server takes in a change by default (1 MiB), it
    /// writes several changes, each record after those its strict refs point at. When writing one fails, those before
    /// it stay written, and calling again writes the rest. A record too large for a change goes in one of its own: a
    /// server that refuses it (`too_large` in [`Store::couldnt_sync`]) leaves the others alone. A circle of strict refs
    /// that is too large in bytes and can't be written in steps goes as it is, and is refused as a whole. The records
    /// refused stay live in `from`, and `to` keeps what it had; [`Store::move_records`] marks them moved all the same,
    /// which leaves those new to `to` live in neither space. Fails with
    /// [`StoreError::Invalid`] when the two spaces are the same, [`StoreError::Unknown`] for a collection the schema
    /// lacks, and [`StoreError::TooLarge`], with nothing written, when more records than one change holds point strict
    /// refs at each other in a circle that can't be written in steps.
    pub fn copy_records(&mut self, from: SpaceId, to: SpaceId, records: &[RecordRef]) -> Result<usize, StoreError> {
        let mut ops = Vec::new();
        let mut n = 0;
        let live = self.live_in(from, to, records)?;
        let moving: BTreeSet<(CollectionId, RecordId)> = live.iter().map(|(c, r)| (c.id, r.id)).collect();
        for (c, mine) in live {
            let theirs = load_visible(&self.conn, &self.schema, to, c.id, mine.id)?;
            let more = move_ops(c, &mine, theirs.as_ref());
            n += usize::from(!more.is_empty());
            ops.extend(more);
        }
        self.unhook_strict_refs(to, &mut ops, &moving)?;
        self.write_ops(to, LEAVE_MUTATION, &Value::from(to.to_string()), ops, usize::MAX)?;
        Ok(n)
    }

    /// The second half of a move: one change in `from` with a `Move` tombstone, naming `to`, for each of `records`
    /// still live there whose copy is live in `to`. Returns how many it marked. Fails as [`Store::copy_records`].
    pub fn mark_moved(&mut self, from: SpaceId, to: SpaceId, records: &[RecordRef]) -> Result<usize, StoreError> {
        let mut ops = Vec::new();
        for (c, mine) in self.live_in(from, to, records)? {
            if load_visible(&self.conn, &self.schema, to, c.id, mine.id)?.is_some_and(|t| !t.is_deleted()) {
                ops.push(Op::Move { coll: c.id, rec: mine.id, to_space: to });
            }
        }
        let n = ops.len();
        self.write_ops(from, LEAVE_MUTATION, &Value::from(to.to_string()), ops, usize::MAX)?;
        Ok(n)
    }

    /// Leaves out of the copies strict refs (design §4.2) to records that neither come along nor live in `to`: null
    /// in a create, no write in an update. The server of a readable or server space refuses a reference to no live
    /// record, which would stop the move for good.
    fn unhook_strict_refs(
        &self,
        to: SpaceId,
        ops: &mut Vec<Op>,
        moving: &BTreeSet<(CollectionId, RecordId)>,
    ) -> Result<(), StoreError> {
        let dangles = |coll: CollectionId, tag: FieldTag, value: &Value| -> Result<bool, StoreError> {
            let Some(target) = strict_target(&self.schema, coll, tag, value) else { return Ok(false) };
            Ok(!moving.contains(&target)
                && load_visible(&self.conn, &self.schema, to, target.0, target.1)?.is_none_or(|r| r.is_deleted()))
        };
        let mut keep = Vec::with_capacity(ops.len());
        for mut op in ops.drain(..) {
            let coll = op.collection();
            match &mut op {
                Op::Set { tag, value, .. } if dangles(coll, *tag, value)? => continue,
                Op::Create { fields, .. } => {
                    for (tag, value) in fields.iter_mut() {
                        if dangles(coll, *tag, value)? {
                            *value = Value::Null;
                        }
                    }
                }
                _ => {}
            }
            keep.push(op);
        }
        *ops = keep;
        Ok(())
    }

    /// Those of `records` live in `from`, with their collections.
    fn live_in(
        &self,
        from: SpaceId,
        to: SpaceId,
        records: &[RecordRef],
    ) -> Result<Vec<(&Collection, Record)>, StoreError> {
        if from == to {
            return Err(StoreError::Invalid("a move goes to another space".into()));
        }
        let mut out = Vec::new();
        for r in records {
            let c = self
                .schema
                .collection(&r.collection)
                .filter(|c| c.kind != CollectionKind::Kv)
                .ok_or_else(|| StoreError::Unknown { what: "collection", name: r.collection.clone() })?;
            if let Some(mine) = load_visible(&self.conn, &self.schema, from, c.id, r.id)?.filter(|m| !m.is_deleted()) {
                out.push((c, mine));
            }
        }
        Ok(out)
    }
}

/// The ops that bring `to`'s copy of a record (if any) up to `mine`: a create when it has none. Otherwise, after an
/// earlier move cut short or a record moved there before: a restore when it is in Trash, the values it lacks or
/// holds older, and for each counter (and each key of a `map<counter>`) the difference, so edits made in the source
/// meanwhile come along and nothing counts twice. A `map<set>` gets the elements it lacks, as a `set` does. A register written in the source with a stamp older than the target's copy loses, as any write
/// would.
fn move_ops(c: &Collection, mine: &Record, theirs: Option<&Record>) -> Vec<Op> {
    let Some(theirs) = theirs else { return merge_ops(c, mine, None) };
    let (coll, rec) = (c.id, mine.id);
    let mut ops = Vec::new();
    let mut live = theirs.clone();
    if live.is_deleted() {
        ops.push(Op::Restore { coll, rec });
        live.deleted.0 = false;
    }
    ops.extend(merge_ops(c, mine, Some(&live)));
    for (&tag, state) in &mine.fields {
        match (state, live.fields.get(&tag)) {
            (FieldState::Counter(m), Some(FieldState::Counter(t))) => {
                let delta = m.value().saturating_sub(t.value());
                if delta != 0 {
                    ops.push(Op::Add { coll, rec, tag, delta });
                }
            }
            // Each key of a `map<counter>` both hold, likewise (`merge_ops` sends the keys the target lacks).
            (FieldState::MapCounter(m), Some(FieldState::MapCounter(t))) => {
                for (key, mt) in m {
                    let Some(tt) = t.get(key) else { continue };
                    let delta = mt.value().saturating_sub(tt.value());
                    if delta != 0 {
                        ops.push(Op::MapAdd { coll, rec, tag, key: key.clone(), delta });
                    }
                }
            }
            _ => {}
        }
    }
    ops
}
