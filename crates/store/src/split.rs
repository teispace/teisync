//! Cutting a copy or an import into the changes it goes up as. Each change must stand by itself once those before it
//! are in: the server of a readable or server space refuses one that points a strict ref (design §4.2) at a record
//! only a later change makes.
//!
//! So what makes records goes first, each after the records its strict refs point at, and records that point at each
//! other in a circle go in one change. The server follows a target's redirects (design §4.3) to the record they lead
//! to, so redirects and the records they lead to go before the refs that need them, too. A circle too large for one is
//! opened where a later `Set` does what the create would have done. Where none does, one of too many ops fails the
//! whole write before any of it is written, and one of too many bytes goes as it is, as a single record too large for a
//! change does: only the server knows its limit.

use std::collections::{BTreeMap, BTreeSet};

use prost::Message;
use teisync_foundation::{CollectionId, FieldTag, RecordId, Value};
use teisync_merge::{MAX_CHANGE_OPS, MAX_REDIRECT_HOPS, MergeKind, Op};
use teisync_proto::pb;
use teisync_schema::{Collection, FieldType, Schema};

use crate::StoreError;
use crate::codec::enc;

pub(crate) type Key = (CollectionId, RecordId);

/// The most bytes of ops ([`op_bytes`]) a change of a copy or an import carries, below the 1 MiB a server takes by
/// default (`max_change_bytes`; the handshake doesn't say what this one takes). A private space's change is padded to
/// a multiple of 64 KiB: this keeps the body within fifteen of them, and leaves the sixteenth for the sealed header.
pub(crate) const PART_BYTES: usize = 15 * (64 << 10) - (2 << 10);

/// What an op takes in the change that carries it: as a private space seals it, which is never less than what a
/// readable or server space sends.
fn op_bytes(op: &Op) -> Result<usize, StoreError> {
    let n = match pb::OpMsg::try_from(op.clone()) {
        Ok(msg) => msg.encoded_len(),
        // One the wire can't carry fails where it is sent.
        Err(_) => enc(op)?.len(),
    };
    Ok(1 + prost::length_delimiter_len(n) + n)
}

/// Where the space holds a record redirected to, if it does.
type Redirect<'a> = &'a dyn Fn(Key) -> Result<Option<RecordId>, StoreError>;

/// What one change of a copy or an import takes, and what its server checks.
#[derive(Clone, Copy)]
pub(crate) struct Room<'a> {
    /// The most records.
    pub(crate) records: usize,
    /// The most bytes, as [`op_bytes`] counts them.
    pub(crate) bytes: usize,
    /// The redirects the space holds, when its server checks strict refs.
    pub(crate) strict: Option<Redirect<'a>>,
}

/// The record a strict ref field points at with `value`; `None` for any other field, and for null.
pub(crate) fn strict_target(schema: &Schema, coll: CollectionId, tag: FieldTag, value: &Value) -> Option<Key> {
    let f = schema.by_id(coll)?.field_by_tag(tag).filter(|f| f.strict)?;
    let (FieldType::Ref(target), Value::Uuid(id)) = (&f.ty, value) else { return None };
    Some((schema.collection(target)?.id, RecordId::from_bytes(*id)))
}

/// The changes `ops` go as: one when they fit, and otherwise several of at most [`MAX_CHANGE_OPS`] ops and what `room`
/// says (more records or bytes only for one record, or a circle of strict refs), in the order to write them. The merge
/// groups `ops` write are whole ([`crate::write::complete_groups`]), and each goes in one change. Fails with
/// [`StoreError::TooLarge`] when no order of changes would pass.
pub(crate) fn split(schema: &Schema, ops: Vec<Op>, room: Room<'_>) -> Result<Vec<Vec<Op>>, StoreError> {
    if ops.is_empty() {
        return Ok(Vec::new());
    }
    let all = Part::of(ops)?;
    if Part::default().takes(&all, room) {
        return Ok(vec![all.ops]);
    }
    let (mut makes, mut rest): (Vec<Op>, Vec<Op>) =
        all.ops.into_iter().partition(|op| makes_record(op) || matches!(op, Op::Redirect { .. }));
    let led = match room.strict {
        Some(held) => leads(schema, &makes, held)?,
        None => BTreeMap::new(),
    };
    let mut circles = in_order(schema, &makes, &led);
    let mut opened = false;
    for circle in circles.iter().filter(|c| c.len() > 1) {
        let bytes = circle.iter().filter_map(|i| makes.get(*i)).map(op_bytes).sum::<Result<usize, _>>()?;
        if circle.len() > MAX_CHANGE_OPS || bytes > room.bytes {
            open(schema, &mut makes, circle, &led, &mut rest);
            opened = true;
        }
    }
    if opened {
        circles = in_order(schema, &makes, &led);
        if let Some(circle) = circles.iter().find(|c| c.len() > MAX_CHANGE_OPS) {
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
    for ops in together.into_iter().chain(by_group(schema, rest)) {
        let more = Part::of(ops)?;
        if !part.takes(&more, room) && !part.ops.is_empty() {
            out.push(std::mem::take(&mut part).ops);
        }
        part.add(more);
    }
    out.push(part.ops);
    Ok(out)
}

/// A change being filled, or ops that go in one together.
#[derive(Default)]
struct Part {
    ops: Vec<Op>,
    bytes: usize,
    records: BTreeSet<Key>,
}

impl Part {
    fn of(ops: Vec<Op>) -> Result<Self, StoreError> {
        Ok(Self {
            bytes: ops.iter().map(op_bytes).sum::<Result<usize, _>>()?,
            records: ops.iter().filter_map(key).collect(),
            ops,
        })
    }

    /// Whether `more` fits in it as well.
    fn takes(&self, more: &Self, room: Room<'_>) -> bool {
        self.ops.len() + more.ops.len() <= MAX_CHANGE_OPS
            && self.bytes + more.bytes <= room.bytes
            && self.records.len() + more.records.difference(&self.records).count() <= room.records
    }

    fn add(&mut self, more: Self) {
        self.bytes += more.bytes;
        self.records.extend(more.records);
        self.ops.extend(more.ops);
    }
}

/// `ops` in order, with the sets of a record's merge group (design §4.2) together: a change that carried some of them
/// would write the others too, as the space shows them by then.
fn by_group(schema: &Schema, ops: Vec<Op>) -> Vec<Vec<Op>> {
    let mut out: Vec<Vec<Op>> = Vec::with_capacity(ops.len());
    let mut at: BTreeMap<(Key, FieldTag), usize> = BTreeMap::new();
    for op in ops {
        if let Op::Set { coll, rec, tag, .. } = &op
            && let Some(first) = schema.by_id(*coll).and_then(|c| c.merge_group(*tag).first().copied())
        {
            let i = *at.entry(((*coll, *rec), first)).or_insert(out.len());
            if let Some(group) = out.get_mut(i) {
                group.push(op);
                continue;
            }
        }
        out.push(vec![op]);
    }
    out
}

pub(crate) fn key(op: &Op) -> Option<Key> {
    Some((op.collection(), op.record()?))
}

/// Whether a record is live from this op on that wasn't before.
fn makes_record(op: &Op) -> bool {
    matches!(op, Op::Create { .. } | Op::Append { .. } | Op::Restore { .. })
}

/// `target` and the records its redirects lead through, as far as the server follows them. `next`: where a record is
/// redirected to.
pub(crate) fn through(
    target: Key,
    next: impl Fn(Key) -> Result<Option<RecordId>, StoreError>,
) -> Result<Vec<Key>, StoreError> {
    let mut out = vec![target];
    let mut at = target;
    for _ in 0..MAX_REDIRECT_HOPS {
        let Some(to) = next(at)? else { break };
        at = (at.0, to);
        out.push(at);
    }
    Ok(out)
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
            let next = |at| Ok(held(at)?.into_iter().chain(written.get(&at).copied()).min());
            out.insert(target, through(target, next)?);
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
pub(crate) fn set_stands_in(c: &Collection, tag: FieldTag) -> bool {
    matches!(c.merge_kind(tag), Some(MergeKind::Lww | MergeKind::Ref))
        && c.merge_group(tag).is_empty()
        && c.subject != Some(tag)
        && c.permits.is_open()
        && !c.restricted()
        && !c.signed
}

/// Tarjan's strongly connected components of a graph, given each node's targets: every component after those it
/// points at, and nodes that point nowhere in their own order. Iterative, since a chain can be as long as a copy.
pub(crate) fn circles(targets: &[Vec<usize>]) -> Vec<Vec<usize>> {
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
        split(schema, ops, Room { records, bytes: usize::MAX, strict: strict.then_some(&|_| Ok(None)) })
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
        // The sets of a merge group go in one, wherever they stand: one more set before them leaves them no room.
        let set = |coll, i, tag| Op::Set { coll: CollectionId(coll), rec: rec(i), tag: FieldTag(tag), value: at(0) };
        let n = MAX_CHANGE_OPS / 2;
        let ops: Vec<_> = (0..n).map(|i| set(4, i, 1)).chain((0..n).map(|i| set(4, i, 2))).collect();
        let parts = cut(&s, [vec![set(1, 0, 2)], ops].concat(), usize::MAX, false).unwrap();
        assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), [MAX_CHANGE_OPS - 1, 2]);
        assert_eq!(parts[1], [set(4, n - 1, 1), set(4, n - 1, 2)]);
        assert_eq!(cut(&s, vec![], 100, true).unwrap(), Vec::<Vec<Op>>::new());
    }

    /// Bytes part a copy as ops do: a record by itself however large, a circle whole unless it can be opened.
    #[test]
    fn parts_hold_so_many_bytes() {
        let s = Schema::from_toml(SCHEMA).unwrap();
        let parts =
            |ops: Vec<Op>, bytes| split(&s, ops, Room { records: 100, bytes, strict: Some(&|_| Ok(None)) }).unwrap();
        let one = op_bytes(&creates(1, 1, |_| Some(1))[0]).unwrap();
        for (bytes, want) in
            [(10 * one, vec![10]), (4 * one, vec![4, 4, 2]), (4 * one - 1, vec![3, 3, 3, 1]), (1, vec![1; 10])]
        {
            let got = parts(creates(1, 10, |_| Some(11)), bytes);
            assert_eq!(got.iter().map(Vec::len).collect::<Vec<_>>(), want, "{bytes}");
        }
        let ring = |coll| creates(coll, 10, |i| Some((i + 1) % 10));
        let opened = parts(ring(1), 4 * one);
        assert!(opened.len() > 2, "{opened:?}");
        assert_eq!(taken(&s, &opened), (true, 10, 10));
        assert_eq!(parts(ring(2), 4 * one).len(), 1, "a circle that can't be opened goes as it is");
        // The same circle, closed by redirects the space holds.
        let held = |(_, id)| Ok((0..10).find(|i| rec(20 + i) == id).map(|i| rec((i + 1) % 10)));
        let through = creates(1, 10, |i| Some(20 + i));
        let opened = split(&s, through, Room { records: 100, bytes: 4 * one, strict: Some(&held) }).unwrap();
        assert!(opened.len() > 2, "{opened:?}");
    }

    /// An op never takes less room than in the change a readable space sends.
    #[test]
    fn an_op_is_weighed_at_least_as_sent() {
        let (coll, rec, tag) = (CollectionId(1), rec(1), FieldTag(1));
        let values = [
            Value::Null,
            Value::Bool(false),
            Value::I64(0),
            Value::I64(i64::MIN),
            Value::F64(0.0),
            Value::from(""),
            Value::from("a"),
            Value::Bytes(vec![0; 300]),
            at(1),
            Value::List(vec![Value::Null; 50]),
            Value::Map([(String::new(), Value::Null), ("k".into(), Value::I64(-1))].into()),
        ];
        let mut ops = vec![
            Op::Create { coll, rec, fields: values.iter().map(|v| (tag, v.clone())).collect() },
            Op::Append { coll, rec, items: values.to_vec(), series: None },
            Op::Add { coll, rec, tag, delta: -1 },
            Op::MapAdd { coll, rec, tag, key: String::new(), delta: i64::MIN },
            Op::Delete { coll, rec },
            Op::Restore { coll, rec },
            Op::Redirect { coll, rec, to: rec },
            Op::Move { coll, rec, to_space: teisync_foundation::SpaceId::from_bytes([1; 16]) },
            Op::KvDel { coll, key: vec![] },
        ];
        for v in values {
            ops.push(Op::Set { coll, rec, tag, value: v.clone() });
            ops.push(Op::SetAdd { coll, rec, tag, elem: v.clone() });
            ops.push(Op::MapSetAdd { coll, rec, tag, key: String::new(), elem: v.clone() });
            ops.push(Op::Put { coll, rec, tag, key: String::new(), value: v.clone() });
            ops.push(Op::Reset { coll, rec, tag, generation: 1, value: v.clone() });
            ops.push(Op::KvPut { coll, key: vec![0], value: v, expires_at: Some(1) });
        }
        for op in ops {
            let (weighed, sent) = (op_bytes(&op).unwrap(), enc(&op).unwrap().len());
            assert!(weighed >= sent, "{weighed} < {sent}: {op:?}");
        }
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
            // A limit of records, or one of bytes that a create or two reach.
            let (records, bytes) = if below(2) == 0 { (1 + below(3), usize::MAX) } else { (100, 1 + below(120)) };
            let parts = split(&s, ops.clone(), Room { records, bytes, strict: Some(&held) }).unwrap();
            let mut served = space.clone();
            for part in &parts {
                assert!(served.takes(&s, part), "round {round}: {part:?} of {parts:?} into {:?}", space.records);
            }
            // Every record and every ref, though a circle opened writes some of its refs as sets.
            let written = |ops: &[Op]| {
                let mut refs = refs_of(&s, ops);
                refs.sort_unstable();
                (refs, ops.iter().filter(|op| !matches!(op, Op::Set { .. })).count())
            };
            assert_eq!(written(&parts.concat()), written(&ops), "round {round}");
            cut_up += usize::from(parts.len() > 1);
            refs += refs_of(&s, &ops).len();
        }
        assert!(cut_up > 10_000 && refs > 20_000, "{cut_up} cut up, {refs} refs");
    }
}
