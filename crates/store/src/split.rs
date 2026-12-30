//! Cutting a copy or an import into the changes it goes up as. Each change must stand by itself once those before it
//! are in: the server of a readable or server space refuses one that points a strict ref (design §4.2) at a record
//! only a later change makes.
//!
//! So what makes records goes first, each after the records its strict refs point at, and records that point at each
//! other in a circle go in one change. The server follows a target's redirects (design §4.3) to the record they lead
//! to, so redirects and the records they lead to go before the refs that need them, too. A circle too large for one is opened where a later `Set` does what the create
//! would have done; where none does, the whole write is refused before any of it is written.

use std::collections::{BTreeMap, BTreeSet};

use teisync_foundation::{CollectionId, FieldTag, RecordId, Value};
use teisync_merge::{MAX_CHANGE_OPS, MAX_REDIRECT_HOPS, MergeKind, Op};
use teisync_schema::{Collection, FieldType, Schema};

use crate::StoreError;

type Key = (CollectionId, RecordId);

/// Where the space holds a record redirected to, if it does.
type Redirect<'a> = &'a dyn Fn(Key) -> Result<Option<RecordId>, StoreError>;

/// The record a strict ref field points at with `value`; `None` for any other field, and for null.
pub(crate) fn strict_target(schema: &Schema, coll: CollectionId, tag: FieldTag, value: &Value) -> Option<Key> {
    let f = schema.by_id(coll)?.field_by_tag(tag).filter(|f| f.strict)?;
    let (FieldType::Ref(target), Value::Uuid(id)) = (&f.ty, value) else { return None };
    Some((schema.collection(target)?.id, RecordId::from_bytes(*id)))
}

/// The changes `ops` go as: one when they fit, and otherwise several of at most [`MAX_CHANGE_OPS`] ops and `records`
/// records (more only for a circle of strict refs), in the order to write them. `strict`: the redirects the space holds,
/// when its server checks strict refs. Fails with [`StoreError::TooLarge`] when no order of changes would pass.
pub(crate) fn split(
    schema: &Schema,
    ops: Vec<Op>,
    records: usize,
    strict: Option<Redirect<'_>>,
) -> Result<Vec<Vec<Op>>, StoreError> {
    if ops.is_empty() {
        return Ok(Vec::new());
    }
    if Part::default().takes(schema, &ops, records) {
        return Ok(vec![ops]);
    }
    let (mut makes, mut rest): (Vec<Op>, Vec<Op>) =
        ops.into_iter().partition(|op| makes_record(op) || matches!(op, Op::Redirect { .. }));
    let led = match strict {
        Some(held) => leads(schema, &makes, held)?,
        None => BTreeMap::new(),
    };
    let too_large = |circle: &&Vec<usize>| circle.len() > MAX_CHANGE_OPS;
    let mut circles = in_order(schema, &makes, &led);
    if circles.iter().any(|c| too_large(&c)) {
        for circle in circles.iter().filter(too_large) {
            open(schema, &mut makes, circle, &led, &mut rest);
        }
        circles = in_order(schema, &makes, &led);
        if let Some(circle) = circles.iter().find(too_large) {
            return Err(StoreError::TooLarge(format!(
                "{} records whose strict refs point at each other; at most {MAX_CHANGE_OPS} go in one write",
                circle.len()
            )));
        }
    }
    let mut makes: Vec<Option<Op>> = makes.into_iter().map(Some).collect();
    let together = circles
        .into_iter()
        .map(|c| c.into_iter().filter_map(|i| makes.get_mut(i).and_then(Option::take)).collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let mut out = Vec::new();
    let mut part = Part::default();
    for ops in together.into_iter().chain(rest.into_iter().map(|op| vec![op])) {
        if !part.takes(schema, &ops, records) && !part.ops.is_empty() {
            out.push(std::mem::take(&mut part).ops);
        }
        part.add(schema, ops);
    }
    out.push(part.ops);
    Ok(out)
}

/// A change being filled.
#[derive(Default)]
struct Part {
    ops: Vec<Op>,
    /// The ops it can come to once each merge group it writes part of is completed.
    count: usize,
    records: BTreeSet<Key>,
}

impl Part {
    /// Whether `ops` fit in it as well.
    fn takes(&self, schema: &Schema, ops: &[Op], records: usize) -> bool {
        let new: BTreeSet<Key> = ops.iter().filter_map(key).filter(|k| !self.records.contains(k)).collect();
        self.count + ops.iter().map(|op| written(schema, op)).sum::<usize>() <= MAX_CHANGE_OPS
            && self.records.len() + new.len() <= records
    }

    fn add(&mut self, schema: &Schema, ops: Vec<Op>) {
        self.count += ops.iter().map(|op| written(schema, op)).sum::<usize>();
        self.records.extend(ops.iter().filter_map(key));
        self.ops.extend(ops);
    }
}

/// How many ops the store writes for `op` at most: a set of a field in a merge group may write the whole group.
fn written(schema: &Schema, op: &Op) -> usize {
    match op {
        Op::Set { coll, tag, .. } => schema.by_id(*coll).map_or(1, |c| c.merge_group(*tag).len().max(1)),
        _ => 1,
    }
}

fn key(op: &Op) -> Option<Key> {
    Some((op.collection(), op.record()?))
}

/// Whether a record is live from this op on that wasn't before.
fn makes_record(op: &Op) -> bool {
    matches!(op, Op::Create { .. } | Op::Append { .. } | Op::Restore { .. })
}

/// For each record a create in `makes` points a strict ref at: it, and those its redirects lead through once all of
/// `makes` is written. A record keeps the smallest target any redirect gave it.
fn leads(schema: &Schema, makes: &[Op], held: Redirect<'_>) -> Result<BTreeMap<Key, Vec<Key>>, StoreError> {
    let mut written: BTreeMap<Key, RecordId> = BTreeMap::new();
    for op in makes {
        if let Op::Redirect { coll, rec, to } = op {
            written.entry((*coll, *rec)).and_modify(|have| *have = (*have).min(*to)).or_insert(*to);
        }
    }
    let mut out = BTreeMap::new();
    for op in makes {
        let Op::Create { coll, fields, .. } = op else { continue };
        for target in fields.iter().filter_map(|(tag, value)| strict_target(schema, *coll, *tag, value)) {
            if out.contains_key(&target) {
                continue;
            }
            let mut through = vec![target];
            let mut at = target;
            for _ in 0..MAX_REDIRECT_HOPS {
                let Some(to) = held(at)?.into_iter().chain(written.get(&at).copied()).min() else { break };
                at = (at.0, to);
                through.push(at);
            }
            out.insert(target, through);
        }
    }
    Ok(out)
}

/// The indexes of `makes` in the order to write them: each create after what makes or redirects the records its strict
/// refs lead through (`led`), each redirect after what makes its record, those of a circle together, and otherwise as
/// they are.
fn in_order(schema: &Schema, makes: &[Op], led: &BTreeMap<Key, Vec<Key>>) -> Vec<Vec<usize>> {
    let mut at: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
    for (i, op) in makes.iter().enumerate() {
        if let Some(key) = key(op) {
            at.entry(key).or_default().push(i);
        }
    }
    let of = |key: &Key| at.get(key).into_iter().flatten().copied();
    let targets = |op: &Op| match op {
        Op::Create { coll, fields, .. } => fields
            .iter()
            .filter_map(|(tag, value)| led.get(&strict_target(schema, *coll, *tag, value)?))
            .flatten()
            .flat_map(of)
            .collect(),
        Op::Redirect { coll, rec, .. } => {
            of(&(*coll, *rec)).filter(|i| makes.get(*i).is_some_and(makes_record)).collect()
        }
        _ => Vec::new(),
    };
    circles(&makes.iter().map(targets).collect::<Vec<_>>())
}

/// Takes the strict refs that lead `circle`'s creates to each other out of them, and writes them as sets in `rest`,
/// where a set does the same.
fn open(schema: &Schema, makes: &mut [Op], circle: &[usize], led: &BTreeMap<Key, Vec<Key>>, rest: &mut Vec<Op>) {
    let inside: BTreeSet<Key> = circle.iter().filter_map(|i| makes.get(*i).and_then(key)).collect();
    for i in circle {
        let Some(Op::Create { coll, rec, fields }) = makes.get_mut(*i) else { continue };
        fields.retain(|(tag, value)| {
            let points_inside = strict_target(schema, *coll, *tag, value)
                .and_then(|k| led.get(&k))
                .is_some_and(|through| through.iter().any(|k| inside.contains(k)));
            let moves = points_inside && schema.by_id(*coll).is_some_and(|c| set_stands_in(c, *tag));
            if moves {
                rest.push(Op::Set { coll: *coll, rec: *rec, tag: *tag, value: value.clone() });
            }
            !moves
        });
    }
}

/// Whether creating a record without field `tag` and setting it in a later change comes to the same as a create with
/// it: a plain last-writer-wins field that nobody judges the create by (write rules, visibility, the record's
/// subject or signature) and that isn't written together with others.
fn set_stands_in(c: &Collection, tag: FieldTag) -> bool {
    matches!(c.merge_kind(tag), Some(MergeKind::Lww | MergeKind::Ref))
        && c.merge_group(tag).is_empty()
        && c.subject != Some(tag)
        && c.permits.is_open()
        && !c.restricted()
        && !c.signed
}

/// Tarjan's strongly connected components of a graph, given each node's targets: every component after those it
/// points at, and nodes that point nowhere in their own order. Iterative, since a chain can be as long as a copy.
fn circles(targets: &[Vec<usize>]) -> Vec<Vec<usize>> {
    #[derive(Clone, Default)]
    struct Node {
        /// When it was found, from 1; 0 before.
        found: usize,
        /// The earliest node of its circle it reaches.
        low: usize,
        placed: bool,
    }
    let mut nodes = vec![Node::default(); targets.len()];
    let (mut found, mut open, mut out) = (0, Vec::new(), Vec::new());
    for root in 0..targets.len() {
        if nodes[root].found > 0 {
            continue;
        }
        let mut path = vec![(root, 0)];
        while let Some((at, next)) = path.last_mut() {
            let at = *at;
            if *next == 0 {
                found += 1;
                (nodes[at].found, nodes[at].low) = (found, found);
                open.push(at);
            }
            if let Some(&to) = targets[at].get(*next) {
                *next += 1;
                if nodes[to].found == 0 {
                    path.push((to, 0));
                } else if !nodes[to].placed {
                    nodes[at].low = nodes[at].low.min(nodes[to].found);
                }
                continue;
            }
            path.pop();
            if let Some((from, _)) = path.last() {
                nodes[*from].low = nodes[*from].low.min(nodes[at].low);
            }
            if nodes[at].low == nodes[at].found {
                let start = open.iter().rposition(|n| *n == at).unwrap_or(0);
                let mut circle = open.split_off(start);
                for n in &circle {
                    nodes[*n].placed = true;
                }
                circle.sort_unstable();
                out.push(circle);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use teisync_foundation::{ChangeId, DeviceId, Hlc, Stamp};
    use teisync_merge::Record;

    use super::*;

    const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { next = { tag = 1, type = "ref<note>", strict = true }, loose = { tag = 2, type = "ref<note>" } }
[collections.fixed]
id = 2
fields = { next = { tag = 1, type = "ref<fixed>", strict = true, merge = "immutable" } }
[collections.ruled]
id = 3
fields = { next = { tag = 1, type = "ref<ruled>", strict = true } }
access = { create_if = "new.next != null" }
[collections.grouped]
id = 4
fields = { next = { tag = 1, type = "ref<grouped>", strict = true, merge_group = "g" }, n = { tag = 2, type = "i64", merge_group = "g" } }
[collections.hidden]
id = 5
fields = { next = { tag = 1, type = "ref<hidden>", strict = true }, n = { tag = 2, type = "i64", visibility = "roles:[1]" } }
[collections.signed]
id = 6
signed = true
fields = { next = { tag = 1, type = "ref<signed>", strict = true }, sig = { tag = 9, type = "bytes", signature = true } }
"#;

    /// Cuts `ops` for a space that holds no redirects.
    fn cut(schema: &Schema, ops: Vec<Op>, records: usize, strict: bool) -> Result<Vec<Vec<Op>>, StoreError> {
        split(schema, ops, records, strict.then_some(&|_| Ok(None)))
    }

    fn rec(n: usize) -> RecordId {
        RecordId::from_bytes((n as u128 + 1).to_be_bytes())
    }

    fn at(n: usize) -> Value {
        Value::Uuid(*rec(n).as_bytes())
    }

    /// `n` creates in collection `coll`, each pointing at `next(i)`.
    fn creates(coll: u16, n: usize, next: impl Fn(usize) -> Option<usize>) -> Vec<Op> {
        let fields = |i| next(i).map(|to| (FieldTag(1), at(to))).into_iter().collect();
        (0..n).map(|i| Op::Create { coll: CollectionId(coll.into()), rec: rec(i), fields: fields(i) }).collect()
    }

    /// Whether the server takes `parts` one after another: every strict ref points at a record made by then, and
    /// each part fits in a change. The records and the refs written, too.
    fn taken(schema: &Schema, parts: &[Vec<Op>]) -> (bool, usize, usize) {
        let (mut made, mut refs, mut ok) = (BTreeSet::new(), 0, true);
        for part in parts {
            ok &= part.len() <= MAX_CHANGE_OPS;
            made.extend(part.iter().filter(|op| makes_record(op)).filter_map(key));
            for op in part {
                let written: Vec<_> = match op {
                    Op::Create { fields, .. } => fields.iter().map(|(t, v)| (*t, v)).collect(),
                    Op::Set { tag, value, .. } => vec![(*tag, value)],
                    _ => vec![],
                };
                for key in written.into_iter().filter_map(|(t, v)| strict_target(schema, op.collection(), t, v)) {
                    refs += 1;
                    ok &= made.contains(&key);
                }
            }
        }
        (ok, made.len(), refs)
    }

    #[test]
    fn records_go_after_those_they_point_at() {
        let s = Schema::from_toml(SCHEMA).unwrap();
        let n = 2 * MAX_CHANGE_OPS + 50;
        // One forward ref; a chain; pairs that point at each other: whole creates, whatever the field is.
        for coll in 1..=6 {
            let one = cut(&s, creates(coll, n, |i| (i == 0).then_some(n - 1)), usize::MAX, true).unwrap();
            assert_eq!((one.len(), taken(&s, &one)), (3, (true, n, 1)));
            let chain = cut(&s, creates(coll, n, |i| Some(i + 1).filter(|i| *i < n)), usize::MAX, true).unwrap();
            assert_eq!((chain.len(), taken(&s, &chain)), (3, (true, n, n - 1)));
            let pairs = cut(&s, creates(coll, n, |i| Some(n - 1 - i)), usize::MAX, true).unwrap();
            assert_eq!((pairs.len(), taken(&s, &pairs)), (3, (true, n, n)));
            assert!(one.iter().chain(&chain).chain(&pairs).flatten().all(makes_record));
        }
    }

    #[test]
    fn a_circle_too_large_for_a_change_is_opened_or_refused() {
        let s = Schema::from_toml(SCHEMA).unwrap();
        let ring = |coll, n| creates(coll, n, move |i| Some((i + 1) % n));
        let n = MAX_CHANGE_OPS + 1;
        let opened = cut(&s, ring(1, n), usize::MAX, true).unwrap();
        assert_eq!((opened.len(), taken(&s, &opened)), (3, (true, n, n)));
        // A set can't stand in for these: refused, unless no server checks them or the circle fits.
        for coll in 2..=6 {
            let refused = cut(&s, ring(coll, n), usize::MAX, true);
            assert!(matches!(refused, Err(StoreError::TooLarge(_))), "{coll}: {refused:?}");
            assert_eq!(cut(&s, ring(coll, n), usize::MAX, false).unwrap().len(), 2, "{coll}");
            assert_eq!(cut(&s, ring(coll, n - 1), usize::MAX, true).unwrap().len(), 1, "{coll}");
        }
        // A ref that isn't strict holds nothing up.
        let mut loose = ring(1, n);
        for op in &mut loose {
            let Op::Create { fields, .. } = op else { continue };
            for (tag, _) in fields {
                *tag = FieldTag(2);
            }
        }
        assert_eq!(cut(&s, loose.clone(), usize::MAX, true).unwrap().concat(), loose);
    }

    #[test]
    fn changes_hold_so_many_records_and_ops() {
        let s = Schema::from_toml(SCHEMA).unwrap();
        // 150 records, 100 a change: in order, and together when they point at each other in a circle.
        let parts = cut(&s, creates(1, 150, |_| Some(149)), 100, true).unwrap();
        assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), [100, 50]);
        assert!(taken(&s, &parts).0);
        let parts = cut(&s, creates(1, 150, |i| Some((i + 1) % 150)), 100, true).unwrap();
        assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), [150]);
        // A set of a field in a group of two may write both.
        let set = |i| Op::Set { coll: CollectionId(4), rec: rec(i), tag: FieldTag(2), value: Value::I64(1) };
        let parts = cut(&s, (0..MAX_CHANGE_OPS).map(set).collect(), usize::MAX, true).unwrap();
        assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), [MAX_CHANGE_OPS / 2, MAX_CHANGE_OPS / 2]);
        assert_eq!(cut(&s, vec![], 100, true).unwrap(), Vec::<Vec<Op>>::new());
    }

    /// The records of a space as its server holds them, and whether it takes a change.
    #[derive(Clone, Default)]
    struct Space {
        records: BTreeMap<Key, Record>,
        now: u64,
    }

    impl Space {
        fn apply(&mut self, schema: &Schema, ops: &[Op]) {
            for op in ops {
                let (coll, id) = key(op).unwrap();
                let c = schema.by_id(coll).unwrap();
                self.now += 1;
                let stamp = Stamp::new(Hlc::from_u64(self.now), DeviceId::from_bytes([1; 16]));
                let rec = self.records.entry((coll, id)).or_insert_with(|| Record::new(coll, id));
                rec.apply(op, stamp, ChangeId::new_random(), &|t| c.merge_kind(t), c.delete).unwrap();
            }
        }

        /// Whether a strict ref to `key` stands: the record its redirects lead to, among those that exist, is live.
        fn stands(&self, mut key: Key) -> bool {
            let exists = |k: &Key| self.records.get(k).is_some_and(|r| r.created.is_some());
            for _ in 0..MAX_REDIRECT_HOPS {
                match self.records.get(&key).and_then(|r| r.redirect).map(|to| (key.0, to)) {
                    Some(to) if exists(&to) => key = to,
                    _ => break,
                }
            }
            exists(&key) && !self.records[&key].is_deleted()
        }

        /// Applies a change and says whether every strict ref it writes stands then, and it redirects only records
        /// that exist.
        fn takes(&mut self, schema: &Schema, ops: &[Op]) -> bool {
            self.apply(schema, ops);
            let mut redirected = ops.iter().filter(|op| matches!(op, Op::Redirect { .. })).filter_map(key);
            refs_of(schema, ops).into_iter().all(|k| self.stands(k))
                && redirected.all(|k| self.records.get(&k).is_some_and(|r| r.created.is_some()))
        }
    }

    fn refs_of(schema: &Schema, ops: &[Op]) -> Vec<Key> {
        let mut out = Vec::new();
        for op in ops {
            match op {
                Op::Create { coll, fields, .. } => {
                    out.extend(fields.iter().filter_map(|(t, v)| strict_target(schema, *coll, *t, v)));
                }
                Op::Set { coll, tag, value, .. } => out.extend(strict_target(schema, *coll, *tag, value)),
                _ => {}
            }
        }
        out
    }

    /// Random copies into a space that holds some of the records already, live, in Trash or redirected: whatever the
    /// server would take as one change, it takes cut up, one change after another.
    #[test]
    fn random_copies_stand_when_cut_up() {
        let s = Schema::from_toml(SCHEMA).unwrap();
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % n as u64).unwrap()
        };
        let (mut cut_up, mut refs) = (0, 0);
        for round in 0..20_000 {
            // Refs a later set can stand in for, or not.
            let coll = CollectionId([1, 2][below(2)]);
            let n = 2 + below(9);
            let (mut space, mut ops) = (Space::default(), Vec::new());
            for i in 0..n {
                let held = below(4) > 0;
                let trashed = held && below(2) == 0;
                if held {
                    space.apply(&s, &[Op::Create { coll, rec: rec(i), fields: vec![] }]);
                }
                if trashed {
                    space.apply(&s, &[Op::Delete { coll, rec: rec(i) }]);
                }
                if held && i > 0 && below(3) == 0 {
                    space.apply(&s, &[Op::Redirect { coll, rec: rec(i), to: rec(below(i)) }]);
                }
                let next = (below(4) > 0).then(|| (FieldTag(1), at(below(n))));
                if !held && below(5) > 0 {
                    ops.push(Op::Create { coll, rec: rec(i), fields: next.into_iter().collect() });
                } else if held && below(2) == 0 {
                    ops.extend(trashed.then_some(Op::Restore { coll, rec: rec(i) }));
                    ops.extend(next.map(|(tag, value)| Op::Set { coll, rec: rec(i), tag, value }));
                } else {
                    continue;
                }
                if i > 0 && below(3) == 0 {
                    ops.push(Op::Redirect { coll, rec: rec(i), to: rec(below(i)) });
                }
            }
            for i in (1..ops.len()).rev() {
                let j = below(i + 1);
                // A record's own ops stay in their order.
                if ops[j..=i].iter().filter(|o| [key(&ops[i]), key(&ops[j])].contains(&key(o))).count() == 2 {
                    ops.swap(i, j);
                }
            }
            // Without the refs that dangle however it is written.
            let mut after = space.clone();
            after.apply(&s, &ops);
            let dangles = |tag, value: &Value| strict_target(&s, coll, tag, value).is_some_and(|k| !after.stands(k));
            ops.retain(|op| !matches!(op, Op::Set { tag, value, .. } if dangles(*tag, value)));
            for op in &mut ops {
                if let Op::Create { fields, .. } = op {
                    fields.retain(|(tag, value)| !dangles(*tag, value));
                }
            }
            assert!(space.clone().takes(&s, &ops), "round {round}");

            let held = |k: Key| Ok(space.records.get(&k).and_then(|r| r.redirect));
            let parts = split(&s, ops.clone(), 1 + below(3), Some(&held)).unwrap();
            let mut served = space.clone();
            for part in &parts {
                assert!(served.takes(&s, part), "round {round}: {part:?} of {parts:?} into {:?}", space.records);
            }
            assert_eq!(parts.concat().len(), ops.len(), "round {round}");
            cut_up += usize::from(parts.len() > 1);
            refs += refs_of(&s, &ops).len();
        }
        assert!(cut_up > 10_000 && refs > 20_000, "{cut_up} cut up, {refs} refs");
    }
}
