//! What the moves into a space ([`crate::leave`]) have brought there of each record's counters and sets.
//!
//! A register says by its stamp whether the source wrote it after its copy was made. A counter and a set don't: when
//! the two differ, either side may have changed. So for each record a move writes, the device keeps what the move's
//! changes gave it, and only what the source has beyond that is still to bring over. What anyone counted, added or took
//! away on the copy stays as they left it.
//!
//! It is kept change by change, with the change that brought it: one the server refuses, or the app discards, brought
//! nothing. The account's other devices keep it as they read the changes, so one of them can go on with a move. Where
//! nothing is known (a copy an older build made, or one read from a snapshot), the difference between the two comes
//! over once, unless only the copy was written since it was made, and the outcome is kept as if a move had brought it.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{ChangeId, FieldTag, SpaceId, Stamp, Value};
use teisync_merge::{ChangeSet, Counted, FieldState, MergeKind, MutationCall, Op, Record, SetElement, Tally};
use teisync_schema::{Collection, Schema};

use crate::codec::{dec, enc};
use crate::leave::LEAVE_MUTATION;
use crate::split::{Key, key};
use crate::sql::Cached;
use crate::store::load_visible;
use crate::{Store, StoreError};

/// Whether a field of this kind adds up what is written to it.
fn tallies(kind: Option<MergeKind>) -> bool {
    matches!(kind, Some(MergeKind::Counter | MergeKind::Set | MergeKind::MapCounter | MergeKind::MapSet))
}

/// Whether records of `c` count or collect anything.
pub(crate) fn tallied(c: &Collection) -> bool {
    c.fields.values().any(|f| tallies(Some(f.merge)))
}

/// Whether `op` counts, or adds or takes away an element.
fn is_tally(op: &Op) -> bool {
    matches!(
        op,
        Op::Add { .. }
            | Op::SetAdd { .. }
            | Op::SetRemove { .. }
            | Op::MapAdd { .. }
            | Op::MapSetAdd { .. }
            | Op::MapSetRemove { .. }
    )
}

/// Keeps what `change`, written here, brings to records of `space` if it is one of a move (`call`).
pub(crate) fn note(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    change: ChangeId,
    call: Option<&MutationCall>,
    ops: &[Op],
) -> Result<(), StoreError> {
    if call.is_none_or(|m| m.name != LEAVE_MUTATION) {
        return Ok(());
    }
    let mut by_record: BTreeMap<Key, Vec<Op>> = BTreeMap::new();
    for op in ops {
        let Some((k, c)) = key(op).and_then(|k| Some((k, schema.by_id(k.0).filter(|c| tallied(c))?))) else { continue };
        match op {
            Op::Create { coll, rec, fields } => {
                let fields = fields.iter().filter(|(tag, _)| tallies(c.merge_kind(*tag))).cloned().collect();
                by_record.entry(k).or_default().push(Op::Create { coll: *coll, rec: *rec, fields });
            }
            op if is_tally(op) => by_record.entry(k).or_default().push(op.clone()),
            _ => {}
        }
    }
    for (k, ops) in by_record {
        // What came before must be known for the sum to mean something.
        if ops.iter().any(|op| matches!(op, Op::Create { .. })) || known(conn, space, k)? {
            keep(conn, space, k, change, &ops)?;
        }
    }
    Ok(())
}

/// [`note`] for a change another device wrote, before it applies here.
pub(crate) fn note_theirs(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    change: ChangeId,
    call: Option<&MutationCall>,
    ops: &[Op],
) -> Result<(), StoreError> {
    if call.is_none_or(|m| m.name != LEAVE_MUTATION) {
        return Ok(());
    }
    // A record comes back that had moved on: what was brought before that says nothing any more.
    for k in ops.iter().filter(|op| matches!(op, Op::Restore { .. })).filter_map(key) {
        if load_visible(conn, schema, space, k.0, k.1)?.is_some_and(|r| r.moved_to.is_some()) {
            forget(conn, space, k)?;
        }
    }
    note(conn, schema, space, change, call, ops)
}

/// `cs` was undone. What a copy it made was found to have ([`Store::keep_brought`]) goes with it.
pub(crate) fn undo(conn: &Connection, cs: &ChangeSet) -> Result<(), StoreError> {
    conn.exec("DELETE FROM _ts_brought WHERE change_id = ?1", [cs.change_id.as_bytes()])?;
    if cs.mutation.as_ref().is_some_and(|m| m.name == LEAVE_MUTATION) {
        for k in cs.ops.iter().filter(|op| matches!(op, Op::Create { .. })).filter_map(key) {
            conn.exec(
                "DELETE FROM _ts_brought WHERE space = ?1 AND coll = ?2 AND id = ?3 AND change_id = ?4",
                params![cs.space_id.as_bytes(), k.0.0, k.1.as_bytes(), ChangeId::nil().as_bytes()],
            )?;
        }
    }
    Ok(())
}

fn keep(conn: &Connection, space: SpaceId, k: Key, change: ChangeId, ops: &[Op]) -> Result<(), StoreError> {
    conn.exec(
        "INSERT OR REPLACE INTO _ts_brought (space, coll, id, change_id, ops) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![space.as_bytes(), k.0.0, k.1.as_bytes(), change.as_bytes(), enc(&ops)?],
    )?;
    Ok(())
}

fn forget(conn: &Connection, space: SpaceId, k: Key) -> Result<(), StoreError> {
    conn.exec(
        "DELETE FROM _ts_brought WHERE space = ?1 AND coll = ?2 AND id = ?3",
        params![space.as_bytes(), k.0.0, k.1.as_bytes()],
    )?;
    Ok(())
}

fn known(conn: &Connection, space: SpaceId, k: Key) -> Result<bool, StoreError> {
    let row = conn.row(
        "SELECT 1 FROM _ts_brought WHERE space = ?1 AND coll = ?2 AND id = ?3 LIMIT 1",
        params![space.as_bytes(), k.0.0, k.1.as_bytes()],
        |_| Ok(()),
    );
    Ok(row.optional()?.is_some())
}

/// When `r` came to be live where it is: made there, or back from another space or from Trash.
fn arrived(r: &Record) -> Stamp {
    r.created.unwrap_or_default().max(r.deleted.1)
}

/// Whether `s` counts or collects.
fn sums(s: &FieldState) -> bool {
    matches!(s, FieldState::Counter(_) | FieldState::Set(_) | FieldState::MapCounter(_) | FieldState::MapSet(_))
}

/// The record a create with what `r` counts and holds makes.
fn whole(r: &Record) -> Op {
    let fields = r.fields.iter().filter(|(_, s)| sums(s)).map(|(tag, s)| (*tag, s.value())).collect();
    Op::Create { coll: r.coll, rec: r.id, fields }
}

/// Applies the ops a change brought to `sum`.
fn add_up(c: &Collection, sum: &mut Record, change: ChangeId, ops: &[Op]) -> Result<(), StoreError> {
    let mut counted = Counted::default();
    for op in ops {
        sum.apply_op(op, Stamp::default(), change, None, &|t| c.merge_kind(t), c.delete, &mut counted)?;
    }
    Ok(())
}

impl Store {
    /// What `theirs`, the copy in `to`, has been given of the counters and sets of `mine` in `from`, as a record that
    /// holds only those; and whether that is kept already.
    pub(crate) fn brought(
        &self,
        (from, to): (SpaceId, SpaceId),
        c: &Collection,
        mine: &Record,
        theirs: &Record,
    ) -> Result<(Record, bool), StoreError> {
        let mut sum = Record::new(c.id, mine.id);
        if !tallied(c) {
            return Ok((sum, true));
        }
        // It moved from there to here, by way of others or not: what it had then is in `mine`.
        let back =
            theirs.is_deleted() && theirs.moved_to.is_some_and(|next| next == from || arrived(mine) > theirs.deleted.1);
        if back {
            // With the changes that added its elements: those `mine` has no more were taken away on the way.
            sum.fields = theirs.fields.iter().filter(|(_, s)| sums(s)).map(|(tag, s)| (*tag, s.clone())).collect();
            return Ok((sum, false));
        }
        let mut st = self
            .conn
            .prepare_cached("SELECT change_id, ops FROM _ts_brought WHERE space = ?1 AND coll = ?2 AND id = ?3")?;
        let rows = st.query_map(params![to.as_bytes(), c.id.0, mine.id.as_bytes()], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut any = false;
        for row in rows {
            let (change, ops) = row?;
            let change = ChangeId::from_slice(&change).ok_or_else(|| StoreError::Corrupt("change id".into()))?;
            add_up(c, &mut sum, change, &dec::<Vec<Op>>(&ops)?)?;
            any = true;
        }
        if any {
            return Ok((sum, true));
        }
        let has = match theirs.created {
            // Only edits of a record whose create the server refused: nothing was brought.
            None => None,
            // Someone wrote on the copy, and nobody in the source since it was made.
            Some(at) if mine.updated <= at && theirs.updated > at => Some(mine),
            // The difference between the two comes over: what another device wrote in the source before the copy was
            // made, and this one heard of after, say.
            _ => Some(theirs),
        };
        if let Some(has) = has {
            add_up(c, &mut sum, ChangeId::nil(), &[whole(has)])?;
        }
        Ok((sum, false))
    }

    /// Keeps `sum`, what [`Store::brought`] found a copy to have when it wasn't known.
    pub(crate) fn keep_brought(&mut self, to: SpaceId, sums: &[Record]) -> Result<(), StoreError> {
        if sums.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        for sum in sums {
            let k = (sum.coll, sum.id);
            forget(&tx, to, k)?;
            keep(&tx, to, k, ChangeId::nil(), &[whole(sum)])?;
        }
        tx.commit()?;
        Ok(())
    }
}

/// `ops`, which bring `theirs` up to `mine` ([`crate::import::merge_ops`]), with the counters and sets as the source
/// changed them beyond what `brought` says the copy was given: the difference of each count, the elements added and
/// those taken away. An element someone added to the copy as well stays there.
pub(crate) fn tally(mine: &Record, theirs: &Record, brought: &Record, mut ops: Vec<Op>) -> Vec<Op> {
    ops.retain(|op| !is_tally(op));
    let (coll, rec) = (mine.coll, mine.id);
    // The difference, or the first count of all, even of nothing.
    let more = |m: &Tally, had: Option<&Tally>| {
        let delta = m.value().saturating_sub(had.map_or(0, Tally::value));
        (delta != 0 || had.is_none()).then_some(delta)
    };
    // A set the source never had and the copy was given lost all its elements on the way.
    let lost: Vec<(FieldTag, FieldState)> = brought
        .fields
        .iter()
        .filter(|(tag, _)| !mine.fields.contains_key(*tag))
        .filter_map(|(tag, state)| match state {
            FieldState::Set(_) => Some((*tag, FieldState::Set(Elems::new()))),
            FieldState::MapSet(_) => Some((*tag, FieldState::MapSet(BTreeMap::new()))),
            _ => None,
        })
        .collect();
    for (&tag, state) in mine.fields.iter().chain(lost.iter().map(|(tag, state)| (tag, state))) {
        let (have, had) = (theirs.fields.get(&tag), brought.fields.get(&tag));
        match state {
            FieldState::Counter(m) => {
                let had = if let Some(FieldState::Counter(t)) = had { Some(t) } else { None };
                ops.extend(more(m, had).map(|delta| Op::Add { coll, rec, tag, delta }));
            }
            FieldState::MapCounter(keys) => {
                for (key, m) in keys {
                    let had = if let Some(FieldState::MapCounter(t)) = had { t.get(key) } else { None };
                    ops.extend(more(m, had).map(|delta| Op::MapAdd { coll, rec, tag, key: key.clone(), delta }));
                }
            }
            FieldState::Set(elems) => {
                let set =
                    |s: Option<&FieldState>| if let Some(FieldState::Set(e)) = s { e.clone() } else { Elems::new() };
                for change in changed(elems, &set(have), &set(had)) {
                    ops.push(match change {
                        Element::Added(elem) => Op::SetAdd { coll, rec, tag, elem },
                        Element::Removed(elem, observed) => Op::SetRemove { coll, rec, tag, elem, observed },
                    });
                }
            }
            FieldState::MapSet(keys) => {
                let none = Elems::new();
                let given = if let Some(FieldState::MapSet(t)) = had { Some(t) } else { None };
                let lost = given.into_iter().flat_map(BTreeMap::keys).filter(|key| !keys.contains_key(*key));
                for (key, elems) in keys.iter().chain(lost.map(|key| (key, &none))) {
                    let set = |s: Option<&FieldState>| match s {
                        Some(FieldState::MapSet(t)) => t.get(key).cloned().unwrap_or_default(),
                        _ => Elems::new(),
                    };
                    for change in changed(elems, &set(have), &set(had)) {
                        let key = key.clone();
                        ops.push(match change {
                            Element::Added(elem) => Op::MapSetAdd { coll, rec, tag, key, elem },
                            Element::Removed(elem, observed) => {
                                Op::MapSetRemove { coll, rec, tag, key, elem, observed }
                            }
                        });
                    }
                }
            }
            _ => {}
        }
    }
    ops
}

type Elems = BTreeMap<Vec<u8>, SetElement>;

enum Element {
    Added(Value),
    Removed(Value, Vec<ChangeId>),
}

/// What the source did to a set since the copy `have` was given `had` of it.
fn changed(mine: &Elems, have: &Elems, had: &Elems) -> Vec<Element> {
    let there = |set: &Elems, k: &Vec<u8>| set.get(k).is_some_and(SetElement::present);
    let mut out = Vec::new();
    // One the copy was given and the source knows nothing of was taken away before the record came to the source.
    let keys = mine.keys().chain(had.keys().filter(|k| !mine.contains_key(*k)));
    for k in keys {
        if let Some(e) = mine.get(k).filter(|e| e.present()) {
            if !there(had, k) && !there(have, k) {
                out.push(Element::Added(e.value.clone()));
            }
        } else if let (Some(copy), Some(given)) = (have.get(k).filter(|c| c.present()), had.get(k))
            && copy.adds.is_subset(&given.adds)
        {
            out.push(Element::Removed(copy.value.clone(), copy.adds.iter().copied().collect()));
        }
    }
    out
}
