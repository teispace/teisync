//! Leaving a space with one's own records (#156; design §4.6, §14.1 G1): the records a member created move to
//! another space, a chunk at a time, before the member leaves.
//!
//! Each record becomes a create in the target with the same id and its current values (a record the target already
//! has from an earlier try gets the values it lacks and what the source counted since, [`crate::brought`]), and a
//! `Move` tombstone in the source that names the target. Other members' edits go with the values as merged; the history
//! stays in the source's log. The two halves are separate local transactions ([`Store::copy_records`], then
//! [`Store::mark_moved`], which marks only records whose copy is in the target), so the SDK can wait for the
//! server to take the copies before the source lets go; a crash between them leaves records in both, and moving again
//! finishes the job without writing them twice.
//!
//! The two halves meet edits made in between: `mark_moved` leaves a record that copying it now would add something to,
//! comparing and marking under one lock, so the SDK copies and marks in rounds until nothing is left. What is done to a
//! copy in the target between two rounds stays: only what changed in the source since comes over. A copy put in Trash
//! stays there and its record leaves all the same, unless it was written in the source later.
//!
//! Strict refs (design §4.2) between moved records come along. [`Store::move_chunks`] puts each record in the chunk of
//! those its refs point at or a later one, and a ref that an earlier build cleared in the copy, since its record came
//! in a later chunk, is written when the move goes on ([`Store::copy_records`], [`Store::finish_moved`]).
//!
//! What moves: live records of table collections and plain append collections that sync, whose `created_by`
//! ([`crate::Row::created_by`]) is the leaver. Key-value entries have no author and stay, and so do series chunks
//! (they live in the log of the space they were written in). Only what this device holds can move: in a space that
//! syncs by rules, records it doesn't hold stay. Files stay held by the source alone: a moved record names the same
//! file, which only members of a space that holds it can download (design §9), and nothing commits it to the target
//! yet.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use teisync_foundation::{ChangeId, CollectionId, FieldTag, Hlc, RecordId, SpaceId, Stamp, Value};
use teisync_merge::{ChangeSet, FieldState, Op, Record};
use teisync_schema::{Collection, CollectionKind, sqlite};

use crate::authors::{Author, Authors};
use crate::brought::{tallied, tally};
use crate::import::merge_ops;
use crate::split::{Key, circles, key, set_stands_in, strict_target, through};
use crate::store::load_visible;
use crate::{Store, StoreError};

/// The mutation the changes of a move carry (for audit; the ops stand).
pub const LEAVE_MUTATION: &str = "space.leave_with";

/// How many records one change of a move carries by default.
pub const LEAVE_CHUNK: usize = 200;

/// Writes to records the target has, by the stamp to write them with ([`Store::date`]).
type Dated = BTreeMap<Hlc, Vec<Op>>;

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
            self.each_record(space, c, false, |rec| {
                if authors.of_record(space, &rec)?.0 == Some(author) {
                    out.push(RecordRef { collection: c.name.clone(), id: rec.id });
                }
                Ok(())
            })?;
        }
        Ok(out)
    }

    /// Runs `f` on the records of `c` in `space` this device holds, live ones or those in Trash, in creation order.
    fn each_record(
        &self,
        space: SpaceId,
        c: &Collection,
        deleted: bool,
        mut f: impl FnMut(Record) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT _meta FROM {} WHERE _space = ?1 AND _deleted = ?2 ORDER BY _created_hlc, id",
            sqlite::table_name(c)
        ))?;
        let rows = st.query_map((space.as_bytes(), deleted), |r| r.get::<_, Option<Vec<u8>>>(0))?;
        for meta in rows {
            if let Some(meta) = meta? {
                f(crate::codec::dec(&meta)?)?;
            }
        }
        Ok(())
    }

    /// `records` of `from` in the chunks to move them to `to` in, about [`LEAVE_CHUNK`] each: as they are, but each
    /// record with those its strict refs lead to (through redirects too, design §4.3) or after them, and records that
    /// point at each other in a circle in one chunk, however many they are. So [`Store::copy_records`] of one chunk
    /// after the other leaves out no strict ref to a record that moves. Fails with [`StoreError::Unknown`] for a
    /// collection the schema lacks.
    pub fn move_chunks(
        &self,
        from: SpaceId,
        to: SpaceId,
        records: &[RecordRef],
    ) -> Result<Vec<Vec<RecordRef>>, StoreError> {
        let colls = records.iter().map(|r| self.moving_collection(r)).collect::<Result<Vec<_>, _>>()?;
        let strict: BTreeMap<CollectionId, Vec<FieldTag>> = colls.iter().map(|c| (c.id, strict_refs(c))).collect();
        if strict.values().all(Vec::is_empty) {
            return Ok(records.chunks(LEAVE_CHUNK).map(<[_]>::to_vec).collect());
        }
        let at: BTreeMap<(CollectionId, RecordId), usize> =
            records.iter().zip(&colls).enumerate().map(|(i, (r, c))| ((c.id, r.id), i)).collect();
        // Where a record is redirected once all have moved: the smaller target wins.
        let next = |key: Key| -> Result<Option<RecordId>, StoreError> {
            let redirect = |space| {
                Ok::<_, StoreError>(
                    load_visible(&self.conn, &self.schema, space, key.0, key.1)?.and_then(|r| r.redirect),
                )
            };
            let mine = if at.contains_key(&key) { redirect(from)? } else { None };
            Ok(redirect(to)?.into_iter().chain(mine).min())
        };
        let mut led: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
        let mut targets = Vec::with_capacity(records.len());
        for (r, c) in records.iter().zip(&colls) {
            let tags = strict.get(&c.id).map(Vec::as_slice).unwrap_or_default();
            let mine = if tags.is_empty() { None } else { load_visible(&self.conn, &self.schema, from, c.id, r.id)? };
            let target = |tag: &FieldTag| strict_target(&self.schema, c.id, *tag, &mine.as_ref()?.get(*tag)?);
            let mut all = Vec::new();
            for target in tags.iter().filter_map(target) {
                let on_the_way = match led.entry(target) {
                    Entry::Occupied(e) => e.into_mut(),
                    Entry::Vacant(e) => {
                        let keys = through(target, next)?;
                        e.insert(keys.iter().filter_map(|k| at.get(k).copied()).collect())
                    }
                };
                all.extend_from_slice(on_the_way);
            }
            targets.push(all);
        }
        let mut out: Vec<Vec<RecordRef>> = Vec::new();
        for circle in circles(&targets) {
            let circle: Vec<RecordRef> = circle.into_iter().filter_map(|i| records.get(i).cloned()).collect();
            match out.last_mut() {
                Some(last) if last.len() + circle.len() <= LEAVE_CHUNK => last.extend(circle),
                _ => out.push(circle),
            }
        }
        Ok(out)
    }

    /// Brings the copies in `to` of records of `author` that have left `from` already up to what `from` holds:
    ///
    /// - The strict refs a move by an earlier build left out of them: it moved records in the order of their creation,
    ///   and wrote null for a ref to one that came in a later chunk. Only a null the copy was made with is written over,
    ///   and only when the record it pointed at is live in `to`. ([`Store::copy_records`] does the same for records
    ///   still live in `from`.)
    /// - What was written in `from` after the record left it, by an editor still open on it, say: fields and map keys
    ///   the copy holds older. In a collection where an edit brings a deleted record back it is live in `from` again
    ///   instead, and moves once more.
    ///
    /// Returns how many it wrote.
    pub fn finish_moved(&mut self, from: SpaceId, to: SpaceId, author: Author) -> Result<usize, StoreError> {
        let (dated, _) = self.unfinished(from, to, author)?;
        self.write_dated(to, dated)
    }

    /// How many records of `author` a move from `from` to `to` has yet to bring over or to finish: those live in
    /// `from`, and those [`Store::finish_moved`] would write.
    pub fn left_to_move(&self, from: SpaceId, to: SpaceId, author: Author) -> Result<usize, StoreError> {
        Ok(self.records_created_by(from, author)?.len() + self.unfinished(from, to, author)?.1)
    }

    /// What [`Store::finish_moved`] writes, and for how many records.
    fn unfinished(&self, from: SpaceId, to: SpaceId, author: Author) -> Result<(Dated, usize), StoreError> {
        let (mut dated, mut n) = (Dated::new(), 0);
        let mut authors = Authors::new(self)?;
        for c in self.schema.collections.values().filter(|c| c.sync && c.kind == CollectionKind::Table) {
            self.each_record(from, c, true, |mine| {
                let edited = mine.updated > mine.deleted.1;
                if mine.moved_to != Some(to)
                    || !(edited || c.live_fields().iter().any(|f| f.strict))
                    || authors.of_record(from, &mine)?.0 != Some(author)
                {
                    return Ok(());
                }
                let theirs = load_visible(&self.conn, &self.schema, to, c.id, mine.id)?;
                if let Some(theirs) = theirs.filter(|t| !t.is_deleted()) {
                    let mut ops = late_edits(c, &mine, &theirs);
                    ops.extend(lost_refs(c, &mine, &theirs));
                    let ops = self.hooked(to, ops, &BTreeMap::new())?;
                    n += usize::from(!ops.is_empty());
                    self.date(&mine, &theirs, ops, &mut dated);
                }
                Ok(())
            })?;
        }
        Ok((dated, n))
    }

    /// Puts those of `ops`, which bring `theirs` up to `mine`, that write a field or a map key in `dated`, and returns
    /// the others. A change with a stamp of now would win over whatever another device wrote in the target that this
    /// one hasn't heard of yet, so a value goes with the stamp it has in the source (the next one, where that wouldn't
    /// win over what the copy holds), and a ref the copy was made without goes right after its create: a later edit of
    /// it, or someone clearing the ref, still wins.
    fn date(&self, mine: &Record, theirs: &Record, ops: Vec<Op>, dated: &mut Dated) -> Vec<Op> {
        let mut rest = Vec::new();
        for op in ops {
            let stamps = |r: &Record| match &op {
                Op::Set { tag, .. } => match r.fields.get(tag)? {
                    FieldState::Register { stamp, .. } | FieldState::Review { stamp, .. } => Some(*stamp),
                    _ => None,
                },
                Op::Put { tag, key, .. } | Op::Del { tag, key, .. } => match r.fields.get(tag)? {
                    FieldState::Map(keys) => keys.get(key).map(|(stamp, _)| *stamp),
                    _ => None,
                },
                _ => None,
            };
            let Some(source) = stamps(mine) else {
                rest.push(op);
                continue;
            };
            let have = stamps(theirs).unwrap_or_default();
            let least = source.hlc.max(have.hlc);
            let wins = Stamp::new(least, self.device_id()) > have;
            dated.entry(if wins { least } else { least.successor() }).or_default().push(op);
        }
        rest
    }

    /// Writes what [`Store::date`] put by, each stamp in changes of its own. Returns how many ops it wrote.
    fn write_dated(&mut self, to: SpaceId, dated: Dated) -> Result<usize, StoreError> {
        if dated.is_empty() {
            return Ok(0);
        }
        // Values of a change the server refused are told by its stamp ([`wrote`]): what goes in its place needs another.
        let refused: BTreeSet<Hlc> =
            self.couldnt_sync()?.iter().filter(|(cs, ..)| cs.space_id == to).map(|(cs, ..)| cs.hlc).collect();
        let mut n = 0;
        for (mut at, ops) in dated {
            n += ops.len();
            while refused.contains(&at) {
                at = at.successor();
            }
            self.write_ops(to, (LEAVE_MUTATION, &Value::from(to.to_string())), ops, LEAVE_CHUNK, Some(at))?;
        }
        Ok(n)
    }

    /// How many copies of a move from `from` to `to` the server refused ([`Store::couldnt_sync`]) and that are still
    /// missing: a record of the change isn't in `to` with its values in `from`. Once the move went on and wrote them
    /// again, the earlier refusal is still listed but counts no more.
    pub fn refused_copies(&self, from: SpaceId, to: SpaceId) -> Result<usize, StoreError> {
        self.refused_parts(from, to, to)
    }

    /// How many changes with the tombstones of a move from `from` to `to` ([`Store::mark_moved`]) the server refused
    /// and that are still missing: a record of the change is live in `from`.
    pub fn refused_marks(&self, from: SpaceId, to: SpaceId) -> Result<usize, StoreError> {
        self.refused_parts(from, to, from)
    }

    fn refused_parts(&self, from: SpaceId, to: SpaceId, space: SpaceId) -> Result<usize, StoreError> {
        let mut n = 0;
        for (cs, _, _) in self.couldnt_sync()? {
            if cs.space_id == space
                && cs.mutation.as_ref().is_some_and(|m| m.name == LEAVE_MUTATION)
                && self.still_missing(from, to, &cs)?
            {
                n += 1;
            }
        }
        Ok(n)
    }

    fn still_missing(&self, from: SpaceId, to: SpaceId, cs: &ChangeSet) -> Result<bool, StoreError> {
        // One the server refused when it went again after a restore (design §6.5) still shows here.
        if crate::store::is_applied(&self.conn, cs.change_id)? {
            return Ok(true);
        }
        for (coll, rec) in cs.ops.iter().filter_map(key).collect::<BTreeSet<_>>() {
            let Some(c) = self.schema.by_id(coll) else { return Ok(true) };
            let mine = load_visible(&self.conn, &self.schema, from, coll, rec)?;
            if cs.space_id == from {
                if mine.is_none_or(|m| !m.is_deleted() || wrote(cs, &m)) {
                    return Ok(true);
                }
                continue;
            }
            let theirs = load_visible(&self.conn, &self.schema, to, coll, rec)?;
            let lacks = match (&mine, &theirs) {
                // Deleted where it was, rather than moved: nothing to bring over.
                (Some(m), _) if m.is_deleted() && m.moved_to != Some(to) => false,
                (Some(m), Some(t)) => wrote(cs, t) || (!t.is_deleted() && self.adds((from, to), c, m, t)?),
                // Moved here from another space, and written again since.
                (None, Some(t)) => wrote(cs, t),
                _ => true,
            };
            if lacks {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the copy `theirs` was put in Trash, or moved on, after `mine` was last written in `from`: it stays there,
    /// and the record leaves all the same. What is written in `from` later brings it back, and so does moving a record
    /// back to a space it left for `from`.
    fn trashed_since(&self, from: SpaceId, mine: &Record, theirs: Option<&Record>) -> Result<bool, StoreError> {
        let Some(theirs) = theirs else { return Ok(false) };
        Ok(theirs.is_deleted()
            && theirs.created.is_some()
            && mine.updated <= theirs.deleted.1
            && !self.came_back(from, mine, theirs)?)
    }

    /// Whether copying `mine` now would change what its copy `theirs` in `to` shows.
    fn adds(
        &self,
        (from, to): (SpaceId, SpaceId),
        c: &Collection,
        mine: &Record,
        theirs: &Record,
    ) -> Result<bool, StoreError> {
        let (brought, _) = self.brought((from, to), c, mine, theirs)?;
        let mut ops = move_ops(c, mine, theirs, &brought);
        ops.extend(lost_refs(c, mine, theirs));
        if ops.is_empty() {
            return Ok(false);
        }
        let mut after = theirs.clone();
        let now = Stamp::new(Hlc::from_u64(u64::MAX), self.device_id());
        for op in self.hooked(to, ops, &BTreeMap::new())? {
            after.apply(&op, now, ChangeId::new_random(), &|t| c.merge_kind(t), c.delete)?;
        }
        Ok(after.created.is_some() != theirs.created.is_some()
            || after.redirect != theirs.redirect
            || after.fields.keys().any(|t| after.get(*t) != theirs.get(*t)))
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
    /// `to`'s copy up to them). Records no longer live in `from` are skipped, and so are those whose copy went to Trash
    /// after they were last written. Returns how many it wrote. Past
    /// [`teisync_merge::MAX_CHANGE_OPS`] ops, or more bytes than a server takes in a change by default (1 MiB), it
    /// writes several changes, each record after those its strict refs point at. When writing one fails, those before
    /// it stay written, and calling again writes the rest. A record too large for a change goes in one of its own: a
    /// server that refuses it (`too_large` in [`Store::couldnt_sync`]) leaves the others alone. A circle of strict refs
    /// that is too large in bytes and can't be written in steps goes as it is, and is refused as a whole. The records
    /// refused stay live in `from`, and `to` keeps what it had; [`Store::move_records`] marks them moved all the same,
    /// which leaves those new to `to` live in neither space.
    ///
    /// A strict ref to a record that is neither among `records` nor live in `to` is left out. Copying in the chunks
    /// [`Store::move_chunks`] makes leaves out only those to records that stay behind. Fails with
    /// [`StoreError::Invalid`] when the two spaces are the same, [`StoreError::Unknown`] for a collection the schema
    /// lacks, and [`StoreError::TooLarge`], with nothing written, when more records than one change holds point strict
    /// refs at each other in a circle that can't be written in steps.
    pub fn copy_records(&mut self, from: SpaceId, to: SpaceId, records: &[RecordRef]) -> Result<usize, StoreError> {
        let (mut ops, mut dated) = (Vec::new(), Dated::new());
        let mut n = 0;
        let mut live = Vec::new();
        for (c, mine) in self.live_in(from, to, records)? {
            let theirs = load_visible(&self.conn, &self.schema, to, c.id, mine.id)?;
            if !self.trashed_since(from, &mine, theirs.as_ref())? {
                live.push((c, mine, theirs));
            }
        }
        let moving: BTreeMap<Key, Option<RecordId>> = live.iter().map(|(c, r, _)| ((c.id, r.id), r.redirect)).collect();
        let mut found = Vec::new();
        for (c, mine, theirs) in live {
            let more = if let Some(theirs) = &theirs {
                let (brought, keep) = self.brought((from, to), c, &mine, theirs)?;
                let mut more = move_ops(c, &mine, theirs, &brought);
                more.extend(lost_refs(c, &mine, theirs));
                if keep {
                    found.push(brought);
                }
                more
            } else {
                merge_ops(c, &mine, None)
            };
            let more = self.hooked(to, more, &moving)?;
            n += usize::from(!more.is_empty());
            ops.extend(match &theirs {
                Some(theirs) => self.date(&mine, theirs, more, &mut dated),
                None => more,
            });
        }
        self.keep_brought(to, &found)?;
        self.write_ops(to, (LEAVE_MUTATION, &Value::from(to.to_string())), ops, usize::MAX, None)?;
        // After the records they point at.
        self.write_dated(to, dated)?;
        Ok(n)
    }

    /// The second half of a move: one change in `from` with a `Move` tombstone, naming `to`, for each of `records`
    /// still live there whose copy is in `to` and has all that copying it now would bring, or went to Trash there after
    /// the record was last written. One edited since it was copied stays: copy it again first. Returns how many it
    /// marked. Fails as [`Store::copy_records`].
    pub fn mark_moved(&mut self, from: SpaceId, to: SpaceId, records: &[RecordRef]) -> Result<usize, StoreError> {
        self.mark(from, to, records, None)
    }

    /// [`Store::mark_moved`] for a move of all that `author` created in `from`, which waits for the server: a record
    /// also stays while a change of the move that writes its copy is in the outbox, and while it points a strict ref at
    /// another record of `author` that has yet to come along.
    pub fn mark_moved_of(
        &mut self,
        from: SpaceId,
        to: SpaceId,
        author: Author,
        records: &[RecordRef],
    ) -> Result<usize, StoreError> {
        self.mark(from, to, records, Some(author))
    }

    fn mark(
        &mut self,
        from: SpaceId,
        to: SpaceId,
        records: &[RecordRef],
        author: Option<Author>,
    ) -> Result<usize, StoreError> {
        let mut ops = Vec::new();
        {
            let mut authors = Authors::new(self)?;
            let waiting = if author.is_some() { self.waiting_copies(to)? } else { BTreeSet::new() };
            for (c, mine) in self.live_in(from, to, records)? {
                let copy = load_visible(&self.conn, &self.schema, to, c.id, mine.id)?;
                let Some(theirs) = copy.filter(|t| t.created.is_some()) else { continue };
                // One whose copy went to Trash since leaves as it is: its copy stays there.
                let trashed = self.trashed_since(from, &mine, Some(&theirs))?;
                if waiting.contains(&(c.id, mine.id))
                    || !trashed && (theirs.is_deleted() || self.adds((from, to), c, &mine, &theirs)?)
                {
                    continue;
                }
                if let Some(author) = author
                    && !trashed
                    && self.points_at_one_to_come((from, to), c, &mine, (author, &mut authors))?
                {
                    continue;
                }
                ops.push(Op::Move { coll: c.id, rec: mine.id, to_space: to });
            }
        }
        let n = ops.len();
        self.write_ops(from, (LEAVE_MUTATION, &Value::from(to.to_string())), ops, usize::MAX, None)?;
        Ok(n)
    }

    /// The records that changes of a move waiting for the server write in `to`.
    fn waiting_copies(&self, to: SpaceId) -> Result<BTreeSet<Key>, StoreError> {
        let waiting = self.pending_within(to, usize::MAX >> 1, usize::MAX)?;
        let moves = waiting.iter().filter(|cs| cs.mutation.as_ref().is_some_and(|m| m.name == LEAVE_MUTATION));
        Ok(moves.flat_map(|cs| cs.ops.iter().filter_map(key)).collect())
    }

    /// Whether a strict ref of `mine` leads to a record of `author` that is live in `from` and not yet in `to`.
    fn points_at_one_to_come(
        &self,
        (from, to): (SpaceId, SpaceId),
        c: &Collection,
        mine: &Record,
        (author, authors): (Author, &mut Authors<'_>),
    ) -> Result<bool, StoreError> {
        let there = |space, k: Key| load_visible(&self.conn, &self.schema, space, k.0, k.1);
        let next = |k: Key| -> Result<Option<RecordId>, StoreError> {
            let redirect = |space| {
                Ok::<_, StoreError>(load_visible(&self.conn, &self.schema, space, k.0, k.1)?.and_then(|r| r.redirect))
            };
            Ok(redirect(to)?.into_iter().chain(redirect(from)?).min())
        };
        for tag in strict_refs(c) {
            let target = mine.get(tag).and_then(|v| strict_target(&self.schema, c.id, tag, &v));
            for k in target.map(|t| through(t, next)).transpose()?.into_iter().flatten() {
                let copy = there(to, k)?;
                if copy.as_ref().is_none_or(Record::is_deleted)
                    && let Some(r) = there(from, k)?.filter(|r| !r.is_deleted())
                    && !self.trashed_since(from, &r, copy.as_ref())?
                    && authors.of_record(from, &r)?.0 == Some(author)
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// `ops` without the strict refs (design §4.2) that lead, through redirects too, to records that neither come along
    /// nor live in `to`: null in a create, no write in an update. The server of a readable or server space refuses a
    /// reference to no live record, which would stop the move for good.
    fn hooked(
        &self,
        to: SpaceId,
        ops: Vec<Op>,
        moving: &BTreeMap<Key, Option<RecordId>>,
    ) -> Result<Vec<Op>, StoreError> {
        let dangles = |coll: CollectionId, tag: FieldTag, value: &Value| -> Result<bool, StoreError> {
            let Some(target) = strict_target(&self.schema, coll, tag, value) else { return Ok(false) };
            let there = |k: Key| load_visible(&self.conn, &self.schema, to, k.0, k.1);
            let redirect = |k: Key| {
                let mine = moving.get(&k).copied().flatten();
                Ok(there(k)?.and_then(|r| r.redirect).into_iter().chain(mine).min())
            };
            // The last of them that exists counts, as on the server.
            let mut live = false;
            for (i, k) in through(target, redirect)?.into_iter().enumerate() {
                let theirs = there(k)?.filter(|r| r.created.is_some() || !r.fields.is_empty());
                if i > 0 && theirs.is_none() && !moving.contains_key(&k) {
                    break;
                }
                live = moving.contains_key(&k) || theirs.is_some_and(|r| !r.is_deleted());
            }
            Ok(!live)
        };
        let mut keep = Vec::with_capacity(ops.len());
        for mut op in ops {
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
        Ok(keep)
    }

    /// The collection of a record that moves.
    fn moving_collection(&self, r: &RecordRef) -> Result<&Collection, StoreError> {
        self.schema
            .collection(&r.collection)
            .filter(|c| c.kind != CollectionKind::Kv)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: r.collection.clone() })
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
            let c = self.moving_collection(r)?;
            if let Some(mine) = load_visible(&self.conn, &self.schema, from, c.id, r.id)?.filter(|m| !m.is_deleted()) {
                out.push((c, mine));
            }
        }
        Ok(out)
    }
}

/// The ops that bring `theirs`, the copy a record has in the target, up to `mine`, after an earlier move cut short, for
/// a record moved there before, or for one edited in the source since it was copied: a restore when it is in Trash, the
/// values it lacks or holds older, and what the source counted, added and took away beyond what was `brought`
/// ([`Store::brought`]), so nothing counts twice. A register written in the source with a stamp older than the target's
/// copy loses, as any write would.
fn move_ops(c: &Collection, mine: &Record, theirs: &Record, brought: &Record) -> Vec<Op> {
    let (coll, rec) = (c.id, mine.id);
    let mut ops = Vec::new();
    let mut live = theirs.clone();
    if live.is_deleted() {
        ops.push(Op::Restore { coll, rec });
        live.deleted.0 = false;
    }
    ops.extend(merge_ops(c, mine, Some(&live)));
    if tallied(c) { tally(mine, &live, brought, ops) } else { ops }
}

/// The strict ref fields of a collection.
fn strict_refs(c: &Collection) -> Vec<FieldTag> {
    c.live_fields().into_iter().filter(|f| f.strict).map(|f| f.tag).collect()
}

/// Sets of the strict refs `mine` has and its copy was made without: null since the copy's create, though `mine`
/// pointed at a record before that. Someone who cleared the ref since wrote a later null. Only where a set does what
/// the create would have done.
fn lost_refs(c: &Collection, mine: &Record, theirs: &Record) -> Vec<Op> {
    let lost = |tag: &FieldTag| {
        let Some(FieldState::Register { value: Value::Null, stamp }) = theirs.fields.get(tag) else { return None };
        let Some(FieldState::Register { value: value @ Value::Uuid(_), stamp: before }) = mine.fields.get(tag) else {
            return None;
        };
        (theirs.created == Some(*stamp) && before <= stamp).then(|| Op::Set {
            coll: c.id,
            rec: mine.id,
            tag: *tag,
            value: value.clone(),
        })
    };
    strict_refs(c).iter().filter(|tag| set_stands_in(c, **tag)).filter_map(lost).collect()
}

/// What was written to `mine` after it was deleted (moved away) that `theirs` holds older: fields and map keys, whose
/// stamps tell. Not counters and sets, whose states don't say when they changed.
fn late_edits(c: &Collection, mine: &Record, theirs: &Record) -> Vec<Op> {
    let gone = mine.deleted.1;
    let mut late = mine.clone();
    late.redirect = None;
    late.fields.retain(|_, state| match state {
        FieldState::Register { stamp, .. } | FieldState::Review { stamp, .. } => *stamp > gone,
        FieldState::Map(keys) => {
            keys.retain(|_, (stamp, _)| *stamp > gone);
            !keys.is_empty()
        }
        _ => false,
    });
    merge_ops(c, &late, Some(theirs))
}

/// Whether what `cs` wrote shows in `r`: its create, its deletion or the value of a field. By op, since the parts of a
/// change that went again ([`crate::again`]) share its stamp.
fn wrote(cs: &ChangeSet, r: &Record) -> bool {
    let stamp = Stamp::new(cs.hlc, cs.device_id);
    let field = |tag: &FieldTag| match r.fields.get(tag) {
        Some(
            FieldState::Register { stamp: at, .. }
            | FieldState::Review { stamp: at, .. }
            | FieldState::Ranked { stamp: at, .. }
            | FieldState::Claim { stamp: at, .. },
        ) => *at == stamp,
        _ => false,
    };
    cs.ops.iter().filter(|op| key(op) == Some((r.coll, r.id))).any(|op| match op {
        Op::Create { fields, .. } => {
            r.created == Some(stamp)
                || fields.iter().any(|(tag, v)| match (v, r.fields.get(tag)) {
                    (Value::Map(_), Some(FieldState::Map(keys))) => keys.values().any(|(at, _)| *at == stamp),
                    _ => field(tag),
                })
        }
        Op::Append { .. } => r.created == Some(stamp),
        Op::Set { tag, .. } | Op::Resolve { tag, .. } | Op::Reset { tag, .. } => field(tag),
        Op::Put { tag, key, .. } | Op::Del { tag, key, .. } => {
            matches!(r.fields.get(tag), Some(FieldState::Map(keys)) if keys.get(key).is_some_and(|(at, _)| *at == stamp))
        }
        Op::Delete { .. } | Op::Move { .. } => r.deleted == (true, stamp),
        Op::Restore { .. } => r.deleted == (false, stamp),
        _ => false,
    })
}
