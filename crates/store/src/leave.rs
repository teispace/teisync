//! Leaving a space with one's own records (#156; design §4.6, §14.1 G1): the records a member created move to
//! another space, a chunk at a time, before the member leaves.
//!
//! Each record becomes a create in the target with the same id and its current values (a record the target already
//! has from an earlier try gets only the values it lacks, and comes out of Trash), and a `Move` tombstone in the
//! source that names the target. Other members' edits go with the values as merged; the history stays in the
//! source's log. A chunk is two local transactions, one per space, so a crash between them leaves records in both,
//! and moving again finishes the job without writing them twice.
//!
//! What moves: live records of table collections and plain append collections that sync, whose `created_by`
//! ([`crate::Row::created_by`]) is the leaver. Key-value entries have no author and stay, and so do series chunks
//! (they live in the log of the space they were written in). Only what this device holds can move: in a space that
//! syncs by rules, records it doesn't hold stay.

use teisync_foundation::{RecordId, SpaceId, Value};
use teisync_merge::Op;
use teisync_schema::{CollectionKind, sqlite};

use crate::authors::{Author, Authors};
use crate::import::merge_ops;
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
                let rec: teisync_merge::Record = crate::codec::dec(&meta)?;
                if authors.of_record(space, &rec)?.0 == Some(author) {
                    out.push(RecordRef { collection: c.name.clone(), id: rec.id });
                }
            }
        }
        Ok(out)
    }

    /// Moves `records` from `from` to `to` (see the module docs): one change in `to` with their creates, then one in
    /// `from` with their `Move` tombstones. Records no longer live in `from` are skipped. Returns how many moved.
    /// Fails with [`StoreError::Invalid`] when the two spaces are the same, and [`StoreError::Unknown`] for a
    /// collection the schema lacks.
    pub fn move_records(&mut self, from: SpaceId, to: SpaceId, records: &[RecordRef]) -> Result<usize, StoreError> {
        if from == to {
            return Err(StoreError::Invalid("a move goes to another space".into()));
        }
        let mut creates = Vec::new();
        let mut moves = Vec::new();
        for r in records {
            let c = self
                .schema
                .collection(&r.collection)
                .filter(|c| c.kind != CollectionKind::Kv)
                .ok_or_else(|| StoreError::Unknown { what: "collection", name: r.collection.clone() })?;
            let Some(mine) = load_visible(&self.conn, &self.schema, from, c.id, r.id)?.filter(|m| !m.is_deleted())
            else {
                continue;
            };
            match load_visible(&self.conn, &self.schema, to, c.id, r.id)? {
                // Moved there before (and deleted since, or this is a second try after a crash): it comes back.
                Some(theirs) if theirs.is_deleted() => {
                    creates.push(Op::Restore { coll: c.id, rec: r.id });
                    creates.extend(merge_ops(c, &mine, None));
                }
                theirs => creates.extend(merge_ops(c, &mine, theirs.as_ref())),
            }
            moves.push(Op::Move { coll: c.id, rec: r.id, to_space: to });
        }
        if moves.is_empty() {
            return Ok(0);
        }
        let args = Value::from(to.to_string());
        if !creates.is_empty() {
            self.write(to, |w| {
                w.mutation(LEAVE_MUTATION, 1, args.clone());
                creates.iter().try_for_each(|op| w.push_op(op.clone()))
            })?;
        }
        self.write(from, |w| {
            w.mutation(LEAVE_MUTATION, 1, args.clone());
            moves.iter().try_for_each(|op| w.push_op(op.clone()))
        })?;
        Ok(moves.len())
    }
}
