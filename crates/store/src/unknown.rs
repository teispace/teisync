//! Ops and field states this build doesn't know, kept to apply once a build knows them (design §4.3).
//!
//! An op of a newer kind ([`Op::Unknown`]) is skipped where the confirmed state takes it, and so is a write to a
//! field whose state is of a newer kind ([`FieldState::Unknown`](teisync_merge::FieldState::Unknown)): every
//! device of this build skips them the same way. Each such op is noted in `_ts_unknown`, with the change, its place
//! in it, the stamp and seq it came with, and each record whose confirmed state holds an unknown state in
//! `_ts_unknown_state`.
//!
//! The store keeps what this build reads ([`teisync_proto::known_members`]) in `_ts_meta`. When it opens with a
//! build that reads something else (an upgrade), it reads the noted records and ops again: states it now knows
//! take their place, and ops it can now apply apply to the confirmed state at their seq, as when they came (a
//! record let go of for its age is told of it, the record's history gets them, a `first_wins` claim of this
//! device's that loses now is noted), then the visible state is rebuilt. Merges don't depend on the order writes
//! arrive in, so the device ends where a device that knew them from the start is. What it still can't apply stays
//! noted, and so does a row it can't read (a newer build's, after a downgrade): the open goes on without it.
//! Nothing is read when the build is the same.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, DeviceSeq, Hlc, RecordId, Seq, SpaceId, SpaceMode, Stamp};
use teisync_merge::{ChangeSet, Op, Record};
use teisync_schema::Schema;

use crate::codec::{dec, enc};
use crate::sql::Cached;
use crate::store::{CountedIn, apply_base, load_base, meta, pending_of, rebuild, rebuild_records, save_base, set_meta};
use crate::{ChangeTags, StoreError};

/// The `_ts_meta` key of what the build that last opened the store knew.
const KNOWN: &str = "known_members";

/// Notes op `idx` of change `change` (at `seq`, stamped `stamp`), which the confirmed state couldn't take: an unknown
/// op, or the part of a known one that an unknown field state holds off. Noted again (a change met again after a
/// server restore), it keeps the higher seq.
pub(crate) fn note_op(
    conn: &Connection,
    space: SpaceId,
    (change, idx): (ChangeId, usize),
    (seq, stamp): (Seq, Stamp),
    op: &Op,
) -> Result<(), StoreError> {
    let rec = op.record().filter(|_| op.series_chunk().is_none());
    conn.exec(
        "INSERT INTO _ts_unknown (space, change_id, idx, seq, hlc, device, coll, id, op) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
         ON CONFLICT (change_id, idx) DO UPDATE SET seq = max(seq, excluded.seq)",
        params![
            space.as_bytes(),
            change.as_bytes(),
            i64::try_from(idx).unwrap_or(i64::MAX),
            seq.0 as i64,
            stamp.hlc.as_u64() as i64,
            stamp.device.as_bytes(),
            rec.map(|_| op.collection().0),
            rec.map(|r| r.as_bytes().to_vec()),
            enc(op)?
        ],
    )?;
    Ok(())
}

/// Notes that `rec`'s confirmed state holds a field state this build doesn't know.
pub(crate) fn note_record(conn: &Connection, space: SpaceId, rec: &Record) -> Result<(), StoreError> {
    conn.exec(
        "INSERT OR IGNORE INTO _ts_unknown_state (space, coll, id) VALUES (?1, ?2, ?3)",
        params![space.as_bytes(), rec.coll.0, rec.id.as_bytes()],
    )?;
    Ok(())
}

/// What a snapshot page read up to `upto` settles of the noted ops. In a readable or server space the server
/// folded every op it took into the records it sent (it takes none it doesn't know): a record the page replaced
/// holds the effect of the ops noted for it up to there. Records it didn't replace (restricted, let go of for their
/// age) keep theirs. A private space's records the server can't fold.
pub(crate) struct SnapshotCover {
    /// A readable or server space.
    folded: bool,
    /// Ops of a newer kind (their record unknown here) noted up to `upto`.
    unread: bool,
}

impl SnapshotCover {
    pub(crate) fn of(conn: &Connection, space: SpaceId, upto: Seq) -> Result<Self, StoreError> {
        let folded = crate::store::grant_mode(conn, space)?.is_some_and(|m| m != SpaceMode::Private);
        let unread = folded
            && conn.row(
                "SELECT EXISTS (SELECT 1 FROM _ts_unknown WHERE space = ?1 AND coll IS NULL AND seq <= ?2)",
                params![space.as_bytes(), upto.0 as i64],
                |r| r.get(0),
            )?;
        Ok(Self { folded, unread })
    }

    /// The page replaced record `id` of `coll` with the server's.
    pub(crate) fn saved(
        &self,
        conn: &Connection,
        space: SpaceId,
        (coll, id): (CollectionId, RecordId),
        upto: Seq,
    ) -> Result<(), StoreError> {
        if !self.folded {
            return Ok(());
        }
        let (s, i, u) = (space.as_bytes().as_slice(), id.as_bytes().as_slice(), upto.0 as i64);
        conn.exec(
            "DELETE FROM _ts_unknown WHERE space = ?1 AND coll = ?2 AND id = ?3 AND seq <= ?4",
            params![s, coll.0, i, u],
        )?;
        if self.unread {
            // Which record an op of a newer kind writes shows only once it is read: then it isn't applied here.
            conn.exec(
                "INSERT INTO _ts_unknown_snap (space, coll, id, upto) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (space, coll, id) DO UPDATE SET upto = max(upto, excluded.upto)",
                params![s, coll.0, i, u],
            )?;
        }
        Ok(())
    }
}

/// One noted op, as stored.
struct Noted {
    n: i64,
    space: SpaceId,
    change: ChangeId,
    idx: usize,
    seq: Seq,
    stamp: Stamp,
    op: Vec<u8>,
}

/// Per space: the records whose state became known, and the ops applied now.
type Touched = (BTreeSet<(CollectionId, RecordId)>, Vec<Op>);

/// Reads what earlier builds couldn't apply again, when this build reads something else (see the module docs).
/// Runs as the store opens, in one transaction; a row that doesn't read here is kept and skipped.
pub(crate) fn replay(conn: &mut Connection, schema: &Schema, now_ms: u64) -> Result<(), StoreError> {
    let known = teisync_proto::known_members();
    if meta(conn, KNOWN)?.as_deref() == Some(known.as_slice()) {
        return Ok(());
    }
    let mut tx = conn.transaction()?;
    let mut touched: BTreeMap<SpaceId, Touched> = BTreeMap::new();

    // States first, so ops that waited on them apply to what they now are.
    let records: Vec<(Vec<u8>, u32, Vec<u8>)> = {
        let mut st = tx.prepare_cached("SELECT space, coll, id FROM _ts_unknown_state")?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?
    };
    for (s, coll, id) in records {
        let sp = tx.savepoint()?;
        if reread_record(&sp, &s, CollectionId(coll), &id, &mut touched).is_ok() {
            sp.commit()?;
        }
    }

    let noted: Vec<Noted> = {
        let mut st =
            tx.prepare_cached("SELECT n, space, change_id, idx, seq, hlc, device, op FROM _ts_unknown ORDER BY n")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Vec<u8>>(6)?,
                r.get::<_, Vec<u8>>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (n, s, c, idx, seq, hlc, d, op) = row?;
            // An id that doesn't read: the row stays as it is.
            let (Some(space), Some(change), Some(device)) =
                (SpaceId::from_slice(&s), ChangeId::from_slice(&c), DeviceId::from_slice(&d))
            else {
                continue;
            };
            let stamp = Stamp::new(Hlc::from_u64(hlc as u64), device);
            out.push(Noted {
                n,
                space,
                change,
                idx: usize::try_from(idx).unwrap_or(0),
                seq: Seq(seq as u64),
                stamp,
                op,
            });
        }
        out
    };
    let me = meta(&tx, "device_id")?.and_then(|b| DeviceId::from_slice(&b));
    let mut counted: BTreeMap<ChangeId, CountedIn> = BTreeMap::new();
    // One change's ops in a row share its history entry.
    let mut history: Option<(SpaceId, ChangeId, Stamp, crate::history::Before)> = None;
    for n in noted {
        if history.as_ref().is_some_and(|(s, c, ..)| (*s, *c) != (n.space, n.change))
            && let Some((space, change, stamp, before)) = history.take()
        {
            before.record(&tx, schema, space, change, stamp, now_ms)?;
        }
        let before =
            &mut history.get_or_insert_with(|| (n.space, n.change, n.stamp, crate::history::Before::replayed())).3;
        let counted = counted.entry(n.change).or_default();
        let sp = tx.savepoint()?;
        match apply_noted(&sp, schema, &n, (me, now_ms), before, counted) {
            Ok(Some(op)) => {
                sp.commit()?;
                touched.entry(n.space).or_default().1.push(op);
            }
            Ok(None) => sp.commit()?,
            // Not readable here (a newer build's, after a downgrade): it stays as it is.
            Err(_) => drop(sp),
        }
    }
    if let Some((space, change, stamp, before)) = history.take() {
        before.record(&tx, schema, space, change, stamp, now_ms)?;
    }
    // A snapshot's cover matters only while an op of a newer kind it could be about waits.
    tx.exec(
        "DELETE FROM _ts_unknown_snap WHERE NOT EXISTS \
         (SELECT 1 FROM _ts_unknown u WHERE u.space = _ts_unknown_snap.space AND u.coll IS NULL)",
        [],
    )?;

    for (space, (records, ops)) in touched {
        let sp = tx.savepoint()?;
        let rebuilt = rebuild(&sp, schema, space, &ops)
            .and_then(|_| rebuild_records(&sp, schema, space, &pending_of(&sp, space)?, records));
        if rebuilt.is_ok() {
            sp.commit()?;
        }
    }
    set_meta(&tx, KNOWN, &known)?;
    tx.commit()?;
    Ok(())
}

/// Reads record `id`'s unknown states again (the row of `_ts_unknown_state` goes, and comes back if one is still
/// unknown).
fn reread_record(
    conn: &Connection,
    s: &[u8],
    coll: CollectionId,
    id: &[u8],
    touched: &mut BTreeMap<SpaceId, Touched>,
) -> Result<(), StoreError> {
    conn.exec("DELETE FROM _ts_unknown_state WHERE space = ?1 AND coll = ?2 AND id = ?3", params![s, coll.0, id])?;
    let space = SpaceId::from_slice(s).ok_or_else(|| StoreError::Corrupt("space id".into()))?;
    let id = RecordId::from_slice(id).ok_or_else(|| StoreError::Corrupt("record id".into()))?;
    // Gone since (let go of, or dropped with its space): nothing to read.
    let Some(mut rec) = load_base(conn, space, coll, id)? else { return Ok(()) };
    if teisync_proto::reread_record(&mut rec) {
        touched.entry(space).or_default().0.insert((rec.coll, rec.id));
    }
    save_base(conn, space, &rec)
}

/// Applies noted op `n` if this build can, as when it came; returns it when it changed the record or kv state. The
/// row goes, and comes back (with its place) if the op still can't apply.
fn apply_noted(
    conn: &Connection,
    schema: &Schema,
    n: &Noted,
    (me, now_ms): (Option<DeviceId>, u64),
    before: &mut crate::history::Before,
    counted: &mut CountedIn,
) -> Result<Option<Op>, StoreError> {
    let op: Op = dec(&n.op)?;
    conn.exec("DELETE FROM _ts_unknown WHERE n = ?1", [n.n])?;
    let op = teisync_proto::reread_op(&op).unwrap_or(op);
    let at = (n.seq, n.stamp);
    if let Some(id) = op.record().filter(|_| !op.is_unknown() && op.series_chunk().is_none()) {
        // A snapshot replaced the record since, with this op folded in.
        let covered: bool = conn.row(
            "SELECT EXISTS (SELECT 1 FROM _ts_unknown_snap WHERE space = ?1 AND coll = ?2 AND id = ?3 AND upto >= ?4)",
            params![n.space.as_bytes(), op.collection().0, id.as_bytes(), n.seq.0 as i64],
            |r| r.get(0),
        )?;
        if covered {
            return Ok(None);
        }
        // A record let go of for its age: told of the change, as when it came; a fetch brings it back with it.
        if crate::recent::skip(conn, schema, n.space, &op, at, &mut ChangeTags::default())? {
            return Ok(None);
        }
        // A record no longer here otherwise (let go of by rules): the server sends it whole when it comes back.
        if load_base(conn, n.space, op.collection(), id)?.is_none() {
            return Ok(None);
        }
    }
    before.note(conn, schema, n.space, &op)?;
    // A `first_wins` write: a claim of this device's that it loses now is noted, as when it came.
    let claims = crate::claims::Watch::before(conn, schema, n.space, [&op])?;
    apply_base(conn, schema, n.space, &op, at, (n.change, n.idx), counted)?;
    let came = ChangeSet {
        change_id: n.change,
        space_id: n.space,
        device_id: n.stamp.device,
        device_seq: DeviceSeq(0),
        base_seq: Seq::ZERO,
        hlc: n.stamp.hlc,
        schema: 0,
        mutation: None,
        ops: Vec::new(),
    };
    claims.after(conn, n.space, &came, (Some(n.stamp.device) == me, false), now_ms, &mut ChangeTags::default())?;
    Ok(Some(op))
}
