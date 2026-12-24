//! Ops and field states this build doesn't know, kept to apply once a build knows them (design §4.3).
//!
//! An op of a newer kind ([`Op::Unknown`]) is skipped where the confirmed state takes it, and so is a write to a
//! field whose state is of a newer kind ([`FieldState::Unknown`](teisync_merge::FieldState::Unknown)): every
//! device of this build skips them the same way. Each such op is noted in `_ts_unknown`, with the change, stamp and
//! seq it came with, and each record whose confirmed state holds an unknown state in `_ts_unknown_state`.
//!
//! The store keeps what this build knows ([`teisync_proto::known_members`]) in `_ts_meta`. When it opens with a
//! build that knows something else (an upgrade), it reads the noted records and ops again: states it now knows
//! take their place, and ops it can now apply apply to the confirmed state at their seq, then the visible state is
//! rebuilt. A `first_wins` claim of this device's that loses now is noted (`_ts_lost_claim`), as when it came. Merges don't depend on the order writes arrive in, so the device ends where a device that knew them
//! from the start is. What it still can't apply stays noted. Nothing is read when the build is the same.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, DeviceSeq, Hlc, RecordId, Seq, SpaceId, Stamp};
use teisync_merge::{ChangeSet, Op, Record};
use teisync_schema::Schema;

use crate::codec::{dec, enc};
use crate::sql::Cached;
use crate::store::{CountedIn, apply_base, load_base, meta, pending_of, rebuild, rebuild_records, save_base, set_meta};
use crate::{ChangeTags, StoreError};

/// The `_ts_meta` key of what the build that last opened the store knew.
const KNOWN: &str = "known_members";

/// Notes `op` of change `change` (at `seq`, stamped `stamp`), which the confirmed state couldn't take: an unknown
/// op, or the part of a known one that an unknown field state holds off. Noted again (a change met again after a
/// server restore), it keeps the higher seq.
pub(crate) fn note_op(
    conn: &Connection,
    space: SpaceId,
    change: ChangeId,
    (seq, stamp): (Seq, Stamp),
    op: &Op,
) -> Result<(), StoreError> {
    conn.exec(
        "INSERT INTO _ts_unknown (space, change_id, seq, hlc, device, op) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT (change_id, op) DO UPDATE SET seq = max(seq, excluded.seq)",
        params![
            space.as_bytes(),
            change.as_bytes(),
            seq.0 as i64,
            stamp.hlc.as_u64() as i64,
            stamp.device.as_bytes(),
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

/// What a snapshot of a readable or server space read up to `upto` holds already: the server folded every op it
/// took into the records it sent (it takes none it doesn't know), so the ops noted up to there go.
pub(crate) fn snapshot_took(conn: &Connection, space: SpaceId, upto: Seq) -> Result<(), StoreError> {
    conn.exec("DELETE FROM _ts_unknown WHERE space = ?1 AND seq <= ?2", params![space.as_bytes(), upto.0 as i64])?;
    Ok(())
}

/// Per space: the records whose state became known, and the ops applied now.
type Touched = (BTreeSet<(CollectionId, RecordId)>, Vec<Op>);

/// One noted op, as stored.
struct Noted {
    space: SpaceId,
    change: ChangeId,
    seq: Seq,
    stamp: Stamp,
    op: Op,
}

/// Reads what earlier builds couldn't apply again, when this build knows something else (see the module docs).
/// Runs as the store opens, in one transaction.
pub(crate) fn replay(conn: &mut Connection, schema: &Schema, now_ms: u64) -> Result<(), StoreError> {
    let known = teisync_proto::known_members();
    if meta(conn, KNOWN)?.as_deref() == Some(known.as_slice()) {
        return Ok(());
    }
    let tx = conn.transaction()?;
    let mut touched: BTreeMap<SpaceId, Touched> = BTreeMap::new();

    // States first, so ops that waited on them apply to what they now are.
    let records: Vec<(Vec<u8>, u32, Vec<u8>)> = {
        let mut st = tx.prepare_cached("SELECT space, coll, id FROM _ts_unknown_state")?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?
    };
    tx.exec("DELETE FROM _ts_unknown_state", [])?;
    for (s, coll, id) in records {
        let space = SpaceId::from_slice(&s).ok_or_else(|| StoreError::Corrupt("space id".into()))?;
        let id = RecordId::from_slice(&id).ok_or_else(|| StoreError::Corrupt("record id".into()))?;
        // Gone since (let go of, or dropped with its space): nothing to read.
        let Some(mut rec) = load_base(&tx, space, CollectionId(coll), id)? else { continue };
        if teisync_proto::reread_record(&mut rec) {
            touched.entry(space).or_default().0.insert((rec.coll, rec.id));
        }
        // Notes it again if a state is still unknown.
        save_base(&tx, space, &rec)?;
    }

    let noted: Vec<Noted> = {
        let mut st = tx.prepare_cached("SELECT space, change_id, seq, hlc, device, op FROM _ts_unknown ORDER BY n")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        rows.map(|row| {
            let (s, c, seq, hlc, d, op) = row?;
            Ok(Noted {
                space: SpaceId::from_slice(&s).ok_or_else(|| StoreError::Corrupt("space id".into()))?,
                change: ChangeId::from_slice(&c).ok_or_else(|| StoreError::Corrupt("change id".into()))?,
                seq: Seq(seq as u64),
                stamp: Stamp::new(
                    Hlc::from_u64(hlc as u64),
                    DeviceId::from_slice(&d).ok_or_else(|| StoreError::Corrupt("device id".into()))?,
                ),
                op: dec(&op)?,
            })
        })
        .collect::<Result<_, StoreError>>()?
    };
    // Applying notes again what still can't apply, in the same order.
    tx.exec("DELETE FROM _ts_unknown", [])?;
    let mut counted: BTreeMap<ChangeId, CountedIn> = BTreeMap::new();
    let me = meta(&tx, "device_id")?.and_then(|b| DeviceId::from_slice(&b));
    for n in noted {
        let op = teisync_proto::reread_op(&n.op).unwrap_or(n.op);
        // A record no longer here (let go of for its age or by rules): the server sends it whole, with this op's
        // effect, when it comes back.
        if let Some(id) = op.record()
            && op.series_chunk().is_none()
            && load_base(&tx, n.space, op.collection(), id)?.is_none()
        {
            continue;
        }
        // A `first_wins` write: a claim of this device's that it loses now is noted, as when it came.
        let claims = crate::claims::Watch::before(&tx, schema, n.space, [&op])?;
        apply_base(&tx, schema, n.space, &op, (n.seq, n.stamp), n.change, counted.entry(n.change).or_default())?;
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
        claims.after(&tx, n.space, &came, (Some(n.stamp.device) == me, false), now_ms, &mut ChangeTags::default())?;
        touched.entry(n.space).or_default().1.push(op);
    }

    for (space, (records, ops)) in touched {
        rebuild(&tx, schema, space, &ops)?;
        rebuild_records(&tx, schema, space, &pending_of(&tx, space)?, records)?;
    }
    set_meta(&tx, KNOWN, &known)?;
    tx.commit()?;
    Ok(())
}
