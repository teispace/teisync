//! A part of a move or an import that the server refused, written again where that helps: one that was too large in
//! smaller parts, and one that pointed a strict ref (design §4.2) at a record of such a part after it. The handshake
//! doesn't say how large a change the server takes, and an app built before copies were cut by size may have left
//! larger parts in the outbox. What the app wrote under the records of a part goes again behind it, too.
//!
//! The new parts keep the refused change's stamp. The refusal comes right after connecting, often before what other
//! devices wrote meanwhile, and with a stamp of now the old values would win over their edits. With their own they do
//! what the refused change would have done, had the server taken it: whatever was written since, on this device or
//! another, still wins (§4.2). A server takes any stamp that isn't ahead of its time (§3), as it does from a device
//! that was offline, and tells changes apart by their ids and device seqs (§4.5), which are new.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{ChangeId, ErrorKind, FieldTag, Hlc, HlcClock, SpaceId, Value};
use teisync_merge::{ChangeSet, FieldState, MutationCall, Op};

use crate::codec::{dec, enc};
use crate::split::{Key, PART_BYTES, key, strict_target};
use crate::sql::Cached;
use crate::store::{is_discarded, load_base, load_visible, unpend};
use crate::{ChangeTags, IMPORT_MUTATION, LEAVE_MUTATION, Store, StoreError};

/// How often what a change wrote goes again at most. Halves of halves come to about ten times for a server that takes
/// very small changes; past this it is listed as refused, whatever keeps it from being taken.
const MAX_AGAIN: i64 = 16;

/// Ops to write as changes with one mutation and stamp.
struct Batch {
    call: Option<MutationCall>,
    ops: Vec<Vec<Op>>,
    at: Hlc,
}

/// An element of a `set` field, or of one key of a `map<set>`.
struct Element {
    rec: Key,
    tag: FieldTag,
    key: Option<String>,
    value: Value,
}

impl Store {
    /// Writes the ops of `cs`, refused with `code` and undone here, again if it is a part of a move or an import, or
    /// any change that points a strict ref at a record of one still in the outbox: one the app wrote while a part
    /// waited, say, or under what it wrote then. Returns what that changed here, `None` when it doesn't go again.
    ///
    /// All of it is written in the open transaction `tx`, the one that undid `cs`: parts that go again keep its stamp,
    /// so a move couldn't tell what a half of them wrote from `cs` itself, and would wait for it for good.
    ///
    /// One that was too large goes again in parts half as large each time, so a record that is too large by itself ends
    /// up refused alone. One that points at a waiting part goes behind it, and where that part would be refused for the
    /// same reason (they point at each other), the two are cut into parts anew ([`Store::cut_anew`]). What went again
    /// [`MAX_AGAIN`] times goes no more.
    pub(crate) fn write_again(
        &self,
        tx: &Connection,
        clock: &mut HlcClock,
        cs: &ChangeSet,
        code: &str,
    ) -> Result<Option<ChangeTags>, StoreError> {
        let mut times = self.times_again(cs.change_id)?;
        if times >= MAX_AGAIN {
            return Ok(None);
        }
        let mut tags = ChangeTags::default();
        let mut taken = Vec::new();
        let batches = if code == ErrorKind::TooLarge.code() && is_part(cs) {
            let parts = self.parts(cs.space_id, cs.ops.clone(), usize::MAX, PART_BYTES.min(enc(cs)?.len() / 2))?;
            if parts.len() < 2 {
                return Ok(None);
            }
            vec![Batch { call: cs.mutation.clone(), ops: parts, at: cs.hlc }]
        } else if code == ErrorKind::Invalid.code() {
            let waiting = self.waiting(cs.space_id)?;
            let Some(doomed) = self.refused_with(cs, &waiting)? else { return Ok(None) };
            if doomed.is_empty() {
                vec![Batch { call: cs.mutation.clone(), ops: vec![cs.ops.clone()], at: cs.hlc }]
            } else {
                let batches = self.cut_anew(cs, &doomed)?;
                for part in &doomed {
                    times = times.max(self.times_again(part.change_id)?);
                    // It keeps its turn in the device sequence, empty: the server may have it already.
                    if let Some((_, undone)) = unpend(tx, &self.schema, part.change_id, true)? {
                        tags.merge(undone);
                    }
                }
                taken = doomed;
                batches
            }
        } else {
            return Ok(None);
        };
        let taken_out = self.taken_out(std::iter::once(cs).chain(&taken))?;
        let mut written = BTreeSet::new();
        for batch in batches {
            for ops in batch.ops.into_iter().filter(|ops| !ops.is_empty()) {
                let new = self.write_part(tx, clock, cs.space_id, batch.call.as_ref(), ops, Some(batch.at))?;
                let Some(new) = new else { continue };
                tags.merge(new.tags);
                if let Some(change) = new.change {
                    tx.exec(
                        "INSERT INTO _ts_again (change_id, times) VALUES (?1, ?2)",
                        params![change.as_bytes(), times + 1],
                    )?;
                    written.insert(change);
                }
            }
        }
        let ops = self.take_out(cs.space_id, taken_out, &written)?;
        for ops in self.parts(cs.space_id, ops, usize::MAX, PART_BYTES)? {
            if let Some(new) = self.write_part(tx, clock, cs.space_id, None, ops, None)? {
                tags.merge(new.tags);
            }
        }
        tx.exec("DELETE FROM _ts_again WHERE change_id NOT IN (SELECT change_id FROM _ts_outbox)", [])?;
        Ok(Some(tags))
    }

    /// The elements the undone `changes` added to sets and that someone took out since, where the records still show it.
    /// A removal names the changes whose adds it saw, so it wouldn't reach the ones that take their place.
    fn taken_out<'a>(&self, changes: impl Iterator<Item = &'a ChangeSet>) -> Result<Vec<Element>, StoreError> {
        let mut out = Vec::new();
        for cs in changes {
            for k in cs.ops.iter().filter_map(key).collect::<BTreeSet<_>>() {
                let Some(rec) = load_visible(&self.conn, &self.schema, cs.space_id, k.0, k.1)? else { continue };
                for (tag, state) in &rec.fields {
                    let sets: Vec<(Option<&String>, _)> = match state {
                        FieldState::Set(elems) => vec![(None, elems)],
                        FieldState::MapSet(keys) => keys.iter().map(|(key, elems)| (Some(key), elems)).collect(),
                        _ => continue,
                    };
                    for (key, elems) in sets {
                        for e in elems.values().filter(|e| e.removed.contains(&cs.change_id)) {
                            out.push(Element { rec: k, tag: *tag, key: key.cloned(), value: e.value.clone() });
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// The ops that take `elements` out of what the changes `written` added. They go as the app's own removal, not as a
    /// part of the move: what the move brought stays known ([`crate::brought`]), so it doesn't bring them again.
    fn take_out(
        &self,
        space: SpaceId,
        elements: Vec<Element>,
        written: &BTreeSet<ChangeId>,
    ) -> Result<Vec<Op>, StoreError> {
        let mut ops = Vec::new();
        for Element { rec: (coll, rec), tag, key, value: elem } in elements {
            let Some(there) = load_visible(&self.conn, &self.schema, space, coll, rec)? else { continue };
            let elems = match (there.fields.get(&tag), &key) {
                (Some(FieldState::Set(elems)), None) => Some(elems),
                (Some(FieldState::MapSet(keys)), Some(key)) => keys.get(key),
                _ => None,
            };
            let Some(e) = elems.and_then(|e| e.get(&elem.canonical())) else { continue };
            let observed: Vec<ChangeId> = e.adds.intersection(written).copied().collect();
            if !observed.is_empty() {
                ops.push(match key {
                    None => Op::SetRemove { coll, rec, tag, elem, observed },
                    Some(key) => Op::MapSetRemove { coll, rec, tag, key, elem, observed },
                });
            }
        }
        Ok(ops)
    }

    /// How often what `change` writes went again already.
    fn times_again(&self, change: ChangeId) -> Result<i64, StoreError> {
        let times =
            self.conn.row("SELECT times FROM _ts_again WHERE change_id = ?1", [change.as_bytes()], |r| r.get(0));
        Ok(times.optional()?.unwrap_or(0))
    }

    /// The changes still in the outbox, in order.
    fn waiting(&self, space: SpaceId) -> Result<Vec<ChangeSet>, StoreError> {
        let mut st = self.conn.prepare_cached("SELECT body FROM _ts_outbox WHERE space = ?1 ORDER BY n")?;
        let bodies = st.query_map([space.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for body in bodies {
            let cs: ChangeSet = dec(&body?)?;
            if !is_discarded(&cs) {
                out.push(cs);
            }
        }
        Ok(out)
    }

    /// `None` when no strict ref `cs` writes points at a record that one of the `waiting` changes makes. Otherwise the
    /// parts of a move or an import among them that `cs` needs, or that these need in turn, and that the server will
    /// refuse as they are, since they point at a record of `cs`, of a change after them or of another such one. What
    /// the app wrote goes as it wrote it, so none for a change that isn't a part.
    fn refused_with(&self, cs: &ChangeSet, waiting: &[ChangeSet]) -> Result<Option<Vec<ChangeSet>>, StoreError> {
        let mut made: Vec<BTreeSet<Key>> = Vec::with_capacity(waiting.len());
        made.extend(waiting.iter().map(makes));
        let needs = |keys: &BTreeSet<Key>| -> Vec<usize> {
            made.iter().enumerate().filter(|(_, m)| !m.is_disjoint(keys)).map(|(i, _)| i).collect()
        };
        let first = needs(&self.missing(cs)?);
        if first.is_empty() {
            return Ok(None);
        }
        if !is_part(cs) {
            return Ok(Some(Vec::new()));
        }
        let of_cs = makes(cs);
        let missing = waiting.iter().map(|w| self.missing(w)).collect::<Result<Vec<_>, _>>()?;
        let needed: Vec<Vec<usize>> = missing.iter().map(&needs).collect();
        // What `cs` can't go without, however far.
        let mut wanted = BTreeSet::new();
        let mut next = first;
        while let Some(i) = next.pop() {
            if wanted.insert(i) {
                next.extend(needed.get(i).into_iter().flatten());
            }
        }
        let mut doomed: BTreeSet<usize> = missing
            .iter()
            .zip(&needed)
            .enumerate()
            .filter(|(i, (keys, needed))| !keys.is_disjoint(&of_cs) || needed.iter().any(|n| n > i))
            .map(|(i, _)| i)
            .collect();
        loop {
            let more: Vec<usize> = (0..waiting.len())
                .filter(|i| !doomed.contains(i))
                .filter(|i| needed.get(*i).is_some_and(|n| n.iter().any(|n| doomed.contains(n))))
                .collect();
            if more.is_empty() {
                break;
            }
            doomed.extend(more);
        }
        let parts = wanted.intersection(&doomed).filter_map(|i| waiting.get(*i)).filter(|cs| is_part(cs));
        Ok(Some(parts.cloned().collect()))
    }

    /// The records that strict refs `cs` writes point at, and that neither it makes nor the server is known to have.
    fn missing(&self, cs: &ChangeSet) -> Result<BTreeSet<Key>, StoreError> {
        let mut targets = BTreeSet::new();
        for op in &cs.ops {
            match op {
                Op::Create { coll, fields, .. } => {
                    targets.extend(fields.iter().filter_map(|(tag, v)| strict_target(&self.schema, *coll, *tag, v)));
                }
                Op::Set { coll, tag, value, .. } => targets.extend(strict_target(&self.schema, *coll, *tag, value)),
                _ => {}
            }
        }
        let made = makes(cs);
        let mut out = BTreeSet::new();
        for k in targets {
            let there = load_base(&self.conn, cs.space_id, k.0, k.1)?.is_some_and(|r| !r.is_deleted());
            if !made.contains(&k) && !there {
                out.insert(k);
            }
        }
        Ok(out)
    }

    /// `cs` and the parts refused `with` it as they go again: first the records they make, in an order the server takes
    /// (a circle in one change, or opened: [`crate::split`]) and with the earliest of their stamps, so they win over
    /// nothing they didn't before; then what else each wrote, with its own. Fails when no order would pass.
    fn cut_anew(&self, cs: &ChangeSet, with: &[ChangeSet]) -> Result<Vec<Batch>, StoreError> {
        let all = || std::iter::once(cs).chain(with);
        // A record's tombstone waits for a copy as long as a move's change is there ([`Store::mark_moved_of`]).
        let leaves = |m: &&MutationCall| m.name == LEAVE_MUTATION;
        let call = all().filter_map(|p| p.mutation.as_ref()).find(leaves).or(cs.mutation.as_ref()).cloned();
        let (mut first, mut rest) = (Vec::new(), Vec::new());
        for part in all() {
            let (made, other): (Vec<Op>, Vec<Op>) = part.ops.iter().cloned().partition(is_make);
            first.extend(made);
            let ops = self.parts(cs.space_id, other, usize::MAX, PART_BYTES)?;
            rest.push(Batch { call: part.mutation.clone(), ops, at: part.hlc });
        }
        let at = all().map(|p| p.hlc).min().unwrap_or(cs.hlc);
        let first = Batch { call, ops: self.parts(cs.space_id, first, usize::MAX, PART_BYTES)?, at };
        Ok(std::iter::once(first).chain(rest).collect())
    }
}

fn is_part(cs: &ChangeSet) -> bool {
    cs.mutation.as_ref().is_some_and(|m| [IMPORT_MUTATION, LEAVE_MUTATION].contains(&m.name.as_str()))
}

fn is_make(op: &Op) -> bool {
    matches!(op, Op::Create { .. } | Op::Append { .. })
}

/// The records `cs` makes.
fn makes(cs: &ChangeSet) -> BTreeSet<Key> {
    cs.ops.iter().filter(|op| is_make(op)).filter_map(key).collect()
}
