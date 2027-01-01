//! What the moves into a space ([`crate::leave`]) have brought there of each record's counters and sets.
//!
//! A register says by its stamp whether the source wrote it after its copy was made. A counter and a set don't: when
//! the two differ, either side may have changed. So for each record a move writes, the device keeps what the move's
//! changes gave it, and only what the source has beyond that is still to bring over. What anyone counted, added or took
//! away on the copy stays as they left it.
//!
//! It is kept change by change, with the change that brought it: one the server refuses, or the app discards, brought
//! nothing. The account's other devices keep it as they read the changes, so one of them can go on with a move. Where
//! nothing is known (a copy an older build made, or one read from a snapshot), a move does what older builds did: it
//! brings each count to the source's and adds the elements the copy lacks.

use std::collections::{BTreeMap, BTreeSet};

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

/// Among the changes that added an element to a copy: the element was there when the record moved on, so the source got
/// it with the rest.
const WENT_ALONG: ChangeId = ChangeId::nil();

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

/// Keeps what `change` brings to records of `space` if it is one of a move (`call`). `applied`: whether its `ops` have.
pub(crate) fn note(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    change: ChangeId,
    call: Option<&MutationCall>,
    ops: &[Op],
    applied: bool,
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
        if known(conn, space, k)? || starts(conn, schema, (space, k), (change, &ops), applied)? {
            keep(conn, space, k, change, &ops)?;
        }
    }
    Ok(())
}

/// Whether nothing was brought to the record `k` before `ops`, which a move writes (and wrote already, if `applied`).
fn starts(
    conn: &Connection,
    schema: &Schema,
    (space, k): (SpaceId, Key),
    (change, ops): (ChangeId, &[Op]),
    applied: bool,
) -> Result<bool, StoreError> {
    let there = load_visible(conn, schema, space, k.0, k.1)?;
    // What an app counted on a copy can come before the copy, when that was refused and went again.
    if !applied && there.as_ref().is_none_or(|r| r.created.is_none()) {
        return Ok(true);
    }
    if !ops.iter().any(|op| matches!(op, Op::Create { .. })) {
        return Ok(false);
    }
    let (Some(c), Some(there)) = (schema.by_id(k.0), there) else { return Ok(true) };
    // One that this device makes again may have more: what it brought after the create that was refused, say.
    let mut sum = Record::new(k.0, k.1);
    add_up(c, &mut sum, change, if applied { ops } else { &[] })?;
    Ok(there.fields.iter().filter(|(_, s)| sums(s)).all(|(tag, _)| there.get(*tag) == sum.get(*tag)))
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
    note(conn, schema, space, change, call, ops, false)
}

/// `cs` was undone: it brought nothing. A copy it made that was known stays so, with what other changes brought and
/// wrote to it.
pub(crate) fn undo(conn: &Connection, cs: &ChangeSet) -> Result<(), StoreError> {
    for k in cs.ops.iter().filter(|op| matches!(op, Op::Create { .. })).filter_map(key) {
        if known(conn, cs.space_id, k)? {
            conn.exec(
                "INSERT OR IGNORE INTO _ts_brought (space, coll, id, change_id, ops) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    cs.space_id.as_bytes(),
                    k.0.0,
                    k.1.as_bytes(),
                    ChangeId::nil().as_bytes(),
                    enc(&Vec::<Op>::new())?
                ],
            )?;
        }
    }
    conn.exec("DELETE FROM _ts_brought WHERE change_id = ?1", [cs.change_id.as_bytes()])?;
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

/// What makes a record that counts and holds what `r` does, by the changes that added its elements. Its counts come
/// under no change's id.
fn whole(r: &Record) -> BTreeMap<ChangeId, Vec<Op>> {
    let (coll, rec) = (r.coll, r.id);
    let counts = |s: &FieldState| matches!(s, FieldState::Counter(_) | FieldState::MapCounter(_));
    let fields = r.fields.iter().filter(|(_, s)| counts(s)).map(|(tag, s)| (*tag, s.value())).collect();
    let mut out = BTreeMap::from([(ChangeId::nil(), vec![Op::Create { coll, rec, fields }])]);
    let mut add = |e: &SetElement, op: Op| {
        for change in &e.adds {
            out.entry(*change).or_default().push(op.clone());
        }
    };
    for (&tag, state) in &r.fields {
        match state {
            FieldState::Set(elems) => {
                for e in elems.values() {
                    add(e, Op::SetAdd { coll, rec, tag, elem: e.value.clone() });
                }
            }
            FieldState::MapSet(keys) => {
                for (key, e) in keys.iter().flat_map(|(key, elems)| elems.values().map(move |e| (key, e))) {
                    add(e, Op::MapSetAdd { coll, rec, tag, key: key.clone(), elem: e.value.clone() });
                }
            }
            _ => {}
        }
    }
    out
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
    /// holds only those; and whether it is to be kept from now on ([`Store::keep_brought`]).
    pub(crate) fn brought(
        &self,
        (from, to): (SpaceId, SpaceId),
        c: &Collection,
        mine: &Record,
        theirs: &Record,
    ) -> Result<(Record, bool), StoreError> {
        let mut sum = Record::new(c.id, mine.id);
        if !tallied(c) {
            return Ok((sum, false));
        }
        if self.came_back(from, mine, theirs)? {
            sum.fields = theirs.fields.iter().filter(|(_, s)| sums(s)).map(|(tag, s)| (*tag, s.clone())).collect();
            // All of it went along: an element that `mine` knows nothing of was taken away on the way.
            for state in sum.fields.values_mut() {
                let elems: Vec<&mut SetElement> = match state {
                    FieldState::Set(elems) => elems.values_mut().collect(),
                    FieldState::MapSet(keys) => keys.values_mut().flat_map(BTreeMap::values_mut).collect(),
                    _ => continue,
                };
                for e in elems.into_iter().filter(|e| e.present()) {
                    e.adds.insert(WENT_ALONG);
                }
            }
            return Ok((sum, true));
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
        if !any {
            // As older builds did: the source has beyond it what it has beyond the copy. Not kept: what anyone else did to
            // the copy can't be told apart, now or later. By no change's id, so none of its elements is taken out.
            let fields = theirs.fields.iter().filter(|(_, s)| sums(s)).map(|(tag, s)| (*tag, s.value())).collect();
            add_up(c, &mut sum, ChangeId::nil(), &[Op::Create { coll: c.id, rec: mine.id, fields }])?;
        }
        Ok((sum, false))
    }

    /// Whether `mine`, live in `from`, moved there from where `theirs` was, by way of other spaces or not: what `theirs`
    /// counted and held then is in `mine`. The tombstones lead there, also where one was written after the record had
    /// moved on. It may have moved on from `from` and back since, with a tombstone that leads elsewhere.
    pub(crate) fn came_back(&self, from: SpaceId, mine: &Record, theirs: &Record) -> Result<bool, StoreError> {
        if !theirs.is_deleted() || theirs.moved_to.is_none() {
            return Ok(false);
        }
        if arrived(mine) > theirs.deleted.1 {
            return Ok(true);
        }
        let (mut next, mut seen) = (theirs.moved_to, BTreeSet::new());
        while let Some(space) = next.filter(|space| seen.insert(*space)) {
            if space == from {
                return Ok(true);
            }
            let there = load_visible(&self.conn, &self.schema, space, mine.coll, mine.id)?;
            next = there.filter(Record::is_deleted).and_then(|r| r.moved_to);
        }
        Ok(false)
    }

    /// Keeps `sums`, what copies that came back had before ([`Store::brought`]).
    pub(crate) fn keep_brought(&mut self, to: SpaceId, sums: &[Record]) -> Result<(), StoreError> {
        if sums.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        for sum in sums {
            let k = (sum.coll, sum.id);
            forget(&tx, to, k)?;
            for (change, ops) in whole(sum) {
                keep(&tx, to, k, change, &ops)?;
            }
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
    let there = |e: Option<&SetElement>| e.is_some_and(|e| e.adds.iter().any(|change| *change != WENT_ALONG));
    let mut out = Vec::new();
    // One the source knows nothing of was taken away before the record came there, if it went along. Otherwise another
    // device of the account brought it here, and the change that added it in the source has yet to arrive.
    let went = had.iter().filter(|(k, e)| !mine.contains_key(*k) && e.adds.contains(&WENT_ALONG));
    for k in mine.keys().chain(went.map(|(k, _)| k)) {
        if let Some(e) = mine.get(k).filter(|e| e.present()) {
            if !there(had.get(k)) && !there(have.get(k)) {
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
