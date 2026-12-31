//! Sync-rule subscriptions on the device (design §6.3): the buckets a subscription reads, how far it has read each,
//! and which records it holds.
//!
//! A space whose kind syncs by rules is never pulled: its records arrive as bucket pages ([`Store::apply_rows`]).
//! A record stays while some subscription holds it, a window lists it, or a local change to it is waiting. When the
//! last subscription lets go of it (it left the bucket, the subscription ended, the space or the access went, its
//! time passed), it is dropped from the device.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{BucketId, BucketPos, CollectionId, FieldTag, RecordId, Seq, SpaceId, SpaceMode, Value};
use teisync_merge::{Op, Record};
use teisync_schema::{CollectionKind, Schema, SyncMode, sqlite};

use crate::codec::dec;
use crate::sql::Cached;
use crate::store::{load_base, pending_of, rebuild_records, save_base};
use crate::{ChangeTags, Store, StoreError};

pub(crate) type Key = (SpaceId, CollectionId, RecordId);

fn sub_id(id: u64) -> i64 {
    i64::try_from(id).unwrap_or(-1)
}

impl Store {
    /// Whether `space` syncs by rules on this device: its kind says so in the schema, and it isn't private. Known
    /// from the last handshake's grants.
    pub fn syncs_by_rules(&self, space: SpaceId) -> Result<bool, StoreError> {
        Ok(sync_of(&self.conn, &self.schema, space)? == Some(SyncMode::Rules))
    }

    /// Whether this device syncs `space` in full, from its log (design §6.3): the last handshake granted it, and it
    /// doesn't sync by rules (a private space never does). The engine follows the log of every such space, so a
    /// record no subscription or window holds any more stays (unless its collection is restricted, §6.3.2): the
    /// log has already moved past it and wouldn't bring it back. A space the account left, one read only through
    /// windows (a server space it isn't a member of) and one that syncs by rules keep a record only while something
    /// holds it.
    pub fn syncs_in_full(&self, space: SpaceId) -> Result<bool, StoreError> {
        syncs_in_full(&self.conn, &self.schema, space)
    }

    /// Whether this device holds its own acknowledged writes in `space` that only a subscription can keep: in a space
    /// that syncs by rules, or of a restricted collection (design §6.3.2). The next stream status lets go of those
    /// no subscription holds.
    pub fn holds_own(&self, space: SpaceId) -> Result<bool, StoreError> {
        Ok(self.conn.row("SELECT EXISTS (SELECT 1 FROM _ts_own WHERE space = ?1)", [space.as_bytes()], |r| r.get(0))?)
    }

    /// How far subscription `id` has read each of its buckets, to send when subscribing again.
    pub fn rule_positions(&self, id: u64) -> Result<Vec<(SpaceId, BucketId, BucketPos)>, StoreError> {
        positions(&self.conn, id)
    }

    /// The records subscription `id` holds.
    pub fn rule_held(&self, id: u64) -> Result<Vec<Key>, StoreError> {
        let mut st =
            self.conn.prepare_cached("SELECT space, coll, id FROM _ts_held WHERE sub = ?1 ORDER BY space, coll, id")?;
        let rows = st
            .query_map([sub_id(id)], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u32>(1)?, r.get::<_, Vec<u8>>(2)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (s, c, i) = row?;
            if let (Some(s), Some(i)) = (SpaceId::from_slice(&s), RecordId::from_slice(&i)) {
                out.push((s, CollectionId(c), i));
            }
        }
        Ok(out)
    }

    /// Takes one page of a bucket. Returns `None` when it doesn't follow on from what the device has read (a page
    /// went missing): subscribe again from [`Store::rule_positions`]. A page that starts at or before the device's
    /// position is taken: its rows are each record's state when it was read, never older than what the device has.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_rows(
        &mut self,
        id: u64,
        space: SpaceId,
        bucket: BucketId,
        after: BucketPos,
        upto: BucketPos,
        records: &[Record],
        removed: &[(CollectionId, RecordId)],
        reset: bool,
    ) -> Result<Option<ChangeTags>, StoreError> {
        let now = self.now_ms();
        let tx = self.conn.transaction()?;
        let known: Option<i64> =
            tx.row("SELECT id FROM _ts_sub WHERE id = ?1", [sub_id(id)], |r| r.get(0)).optional()?;
        if known.is_none() {
            // Unsubscribed meanwhile.
            return Ok(Some(ChangeTags::default()));
        }
        let mut drop: Vec<Key> = Vec::new();
        let mut have = position(&tx, id, space, bucket)?;
        if reset {
            drop.extend(held_in(&tx, id, space)?);
            tx.exec("DELETE FROM _ts_held WHERE sub = ?1 AND space = ?2", params![sub_id(id), space.as_bytes()])?;
            have = BucketPos::START;
        }
        if after > have {
            return Ok(None);
        }
        let keys: Vec<(CollectionId, RecordId)> = records.iter().map(|r| (r.coll, r.id)).collect();
        // The records are as the server holds them at `upto` or later.
        let cover = crate::unknown::SnapshotCover::of(&tx, space, upto.seq)?;
        for r in records {
            crate::asof::save(&tx, space, r, Some(upto.seq))?;
            cover.saved(&tx, space, (r.coll, r.id), upto.seq)?;
        }
        let pending = pending_of(&tx, space)?;
        let mut tags = rebuild_records(&tx, &self.schema, space, &pending, keys.iter().copied())?;
        {
            let mut hold =
                tx.prepare_cached("INSERT OR IGNORE INTO _ts_held (sub, space, coll, id) VALUES (?1, ?2, ?3, ?4)")?;
            for (c, r) in &keys {
                hold.execute(params![sub_id(id), space.as_bytes(), c.0, r.as_bytes()])?;
            }
            let mut unhold =
                tx.prepare_cached("DELETE FROM _ts_held WHERE sub = ?1 AND space = ?2 AND coll = ?3 AND id = ?4")?;
            for (c, r) in removed {
                unhold.execute(params![sub_id(id), space.as_bytes(), c.0, r.as_bytes()])?;
                drop.push((space, *c, *r));
            }
        }
        if upto > have || reset {
            tx.exec(
                "INSERT INTO _ts_rule_pos (sub, space, bucket, pos) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (sub, space) DO UPDATE SET bucket = excluded.bucket, pos = excluded.pos",
                params![sub_id(id), space.as_bytes(), bucket.0.as_slice(), upto.max(have).encode()],
            )?;
        }
        drop.retain(|(_, c, r)| !keys.contains(&(*c, *r)));
        tags.merge(drop_unheld(&tx, &self.schema, drop)?);
        tags.merge(evict_aged(&tx, &self.schema, now, Some(id))?);
        tx.commit()?;
        self.notify(&tags);
        Ok(Some(tags))
    }

    /// What subscription `id` resolved to on the server: its buckets and time window. Buckets it read before and
    /// doesn't any more (a space left, access lost) are let go of, and so are records older than the window.
    pub fn set_stream_buckets(
        &mut self,
        id: u64,
        buckets: &[(SpaceId, BucketId)],
        since: Option<(FieldTag, u64)>,
    ) -> Result<ChangeTags, StoreError> {
        let now = self.now_ms();
        let tx = self.conn.transaction()?;
        let known: Option<i64> =
            tx.row("SELECT id FROM _ts_sub WHERE id = ?1", [sub_id(id)], |r| r.get(0)).optional()?;
        if known.is_none() {
            return Ok(ChangeTags::default());
        }
        tx.exec(
            "INSERT INTO _ts_rule_sub (sub, since_field, since_window_ms) VALUES (?1, ?2, ?3) \
             ON CONFLICT (sub) DO UPDATE SET since_field = excluded.since_field, \
             since_window_ms = excluded.since_window_ms",
            params![sub_id(id), since.map(|(f, _)| f.0), since.map(|(_, w)| i64::try_from(w).unwrap_or(i64::MAX))],
        )?;
        let mut drop = Vec::new();
        for (space, bucket, _) in positions(&tx, id)? {
            if !buckets.contains(&(space, bucket)) {
                drop.extend(held_in(&tx, id, space)?);
                tx.exec("DELETE FROM _ts_held WHERE sub = ?1 AND space = ?2", params![sub_id(id), space.as_bytes()])?;
                tx.exec(
                    "DELETE FROM _ts_rule_pos WHERE sub = ?1 AND space = ?2",
                    params![sub_id(id), space.as_bytes()],
                )?;
            }
        }
        let mut tags = drop_unheld(&tx, &self.schema, drop)?;
        tags.merge(evict_aged(&tx, &self.schema, now, Some(id))?);
        tx.commit()?;
        self.notify(&tags);
        // A checkpoint: the server read this status after committing every write it acknowledged before it (one
        // connection answers in order), so such a write that no subscription holds now isn't selected: it goes.
        // Every own write waiting here was acknowledged (or marked) before this status: all of them, whatever the
        // clock says now (it may have gone back since an ack).
        tags.merge(self.evict_own(u64::MAX)?);
        Ok(tags)
    }

    /// Lets go of what this device wrote in spaces that sync by rules, acknowledged at or before `cutoff`, that no
    /// subscription holds.
    pub(crate) fn evict_own(&mut self, cutoff: u64) -> Result<ChangeTags, StoreError> {
        let tx = self.conn.transaction()?;
        let cutoff = i64::try_from(cutoff).unwrap_or(i64::MAX);
        let old: Vec<(Vec<u8>, u32, Vec<u8>)> = {
            let mut st = tx.prepare_cached(&format!("SELECT space, coll, id FROM _ts_own o WHERE {OWN_DUE}"))?;
            st.query_map([cutoff], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?
        };
        tx.exec(&format!("DELETE FROM _ts_own AS o WHERE {OWN_DUE}"), [cutoff])?;
        let keys = old
            .into_iter()
            .filter_map(|(s, c, i)| Some((SpaceId::from_slice(&s)?, CollectionId(c), RecordId::from_slice(&i)?)))
            .collect();
        let tags = drop_unheld(&tx, &self.schema, keys)?;
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }

    /// Lets go of records that aged out of their subscriptions' time windows (run it now and then: records leave
    /// a window as time passes, without any write).
    pub fn evict_aged(&mut self) -> Result<ChangeTags, StoreError> {
        let now = self.now_ms();
        let tx = self.conn.transaction()?;
        let tags = evict_aged(&tx, &self.schema, now, None)?;
        tx.commit()?;
        self.notify(&tags);
        Ok(tags)
    }
}

/// The fields a change of this device writes that its reader doesn't see (design §6.3.2), when a subscription already
/// read past the change: the answer to its push was lost, so the server's row came first, cut to what the reader
/// sees, and the change is confirmed only now (`duplicate`, or the log bringing it back). Confirming it would put
/// those fields back, with no later row to cut them again. A change confirmed before its row is cut by that row.
pub(crate) struct Cut(BTreeSet<(CollectionId, RecordId, FieldTag)>);

impl Cut {
    /// Before change ops `ops`, which the server took at `seq`, go into the confirmed state.
    pub(crate) fn before<'a>(
        conn: &Connection,
        schema: &Schema,
        space: SpaceId,
        seq: Seq,
        ops: impl IntoIterator<Item = &'a Op>,
    ) -> Result<Self, StoreError> {
        let mut out = BTreeSet::new();
        for op in ops {
            let (Some(c), Some(id)) = (schema.by_id(op.collection()), op.record()) else { continue };
            let written: Vec<FieldTag> = match op {
                Op::Create { fields, .. } => fields.iter().map(|(t, _)| *t).collect(),
                _ => op.tag().into_iter().collect(),
            };
            for tag in written {
                if c.fields.values().any(|f| f.tag == tag && f.visibility.is_restricted())
                    && read_past(conn, space, (c.id, id), seq)?
                    && load_base(conn, space, c.id, id)?.is_some_and(|r| !r.fields.contains_key(&tag))
                {
                    out.insert((c.id, id, tag));
                }
            }
        }
        Ok(Self(out))
    }

    /// After they went in: takes those fields out again, and out of what the device shows.
    pub(crate) fn after(self, conn: &Connection, schema: &Schema, space: SpaceId) -> Result<ChangeTags, StoreError> {
        if self.0.is_empty() {
            return Ok(ChangeTags::default());
        }
        for (coll, id, tag) in &self.0 {
            if let Some(mut rec) = load_base(conn, space, *coll, *id)?
                && rec.fields.remove(tag).is_some()
            {
                save_base(conn, space, &rec)?;
            }
        }
        let records: BTreeSet<(CollectionId, RecordId)> = self.0.iter().map(|(c, i, _)| (*c, *i)).collect();
        rebuild_records(conn, schema, space, &pending_of(conn, space)?, records)
    }
}

/// Whether a subscription that holds the record has read its bucket past commit `seq`. A position from before a
/// server restore (its bucket zeroed until the bucket is read again) says nothing of the new log.
fn read_past(
    conn: &Connection,
    space: SpaceId,
    (coll, id): (CollectionId, RecordId),
    seq: Seq,
) -> Result<bool, StoreError> {
    let mut st = conn.prepare_cached(
        "SELECT p.pos FROM _ts_held h JOIN _ts_rule_pos p ON p.sub = h.sub AND p.space = h.space \
         WHERE h.space = ?1 AND h.coll = ?2 AND h.id = ?3 AND p.bucket <> zeroblob(16)",
    )?;
    let rows = st.query_map(params![space.as_bytes(), coll.0, id.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?;
    for pos in rows {
        let pos = BucketPos::decode(&pos?).ok_or_else(|| StoreError::Corrupt("bucket position".into()))?;
        if pos >= BucketPos::inside(seq, coll, id) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Own writes due to go: acknowledged at or before the cutoff, and not pinned.
const OWN_DUE: &str = "o.at_ms <= ?1 AND NOT EXISTS \
    (SELECT 1 FROM _ts_pin p WHERE p.space = o.space AND p.coll = o.coll AND p.id = o.id)";

/// Every bucket position of a subscription.
fn positions(conn: &Connection, id: u64) -> Result<Vec<(SpaceId, BucketId, BucketPos)>, StoreError> {
    let mut st = conn.prepare_cached("SELECT space, bucket, pos FROM _ts_rule_pos WHERE sub = ?1 ORDER BY space")?;
    let rows = st
        .query_map([sub_id(id)], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (s, b, p) = row?;
        let (Some(s), Ok(b), Some(p)) =
            (SpaceId::from_slice(&s), <[u8; 16]>::try_from(b.as_slice()), BucketPos::decode(&p))
        else {
            return Err(StoreError::Corrupt("bucket position".into()));
        };
        out.push((s, BucketId(b), p));
    }
    Ok(out)
}

/// The device's position in one bucket (the start when it holds another bucket for the space, or none).
fn position(conn: &Connection, id: u64, space: SpaceId, bucket: BucketId) -> Result<BucketPos, StoreError> {
    let row: Option<(Vec<u8>, Vec<u8>)> = conn
        .row(
            "SELECT bucket, pos FROM _ts_rule_pos WHERE sub = ?1 AND space = ?2",
            params![sub_id(id), space.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match row {
        Some((b, p)) if b == bucket.0 => {
            BucketPos::decode(&p).ok_or_else(|| StoreError::Corrupt("bucket position".into()))?
        }
        _ => BucketPos::START,
    })
}

fn held_in(conn: &Connection, id: u64, space: SpaceId) -> Result<Vec<Key>, StoreError> {
    let mut st = conn.prepare_cached("SELECT coll, id FROM _ts_held WHERE sub = ?1 AND space = ?2")?;
    let rows =
        st.query_map(params![sub_id(id), space.as_bytes()], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (c, i) = row?;
        if let Some(i) = RecordId::from_slice(&i) {
            out.push((space, CollectionId(c), i));
        }
    }
    Ok(out)
}

/// How `space` syncs on this device, from the last handshake's grants: `None` when no grant lists it (never
/// granted, or the account left it). A private space syncs in full whatever its kind says.
pub(crate) fn sync_of(conn: &Connection, schema: &Schema, space: SpaceId) -> Result<Option<SyncMode>, StoreError> {
    let grant: Option<(String, i16)> = conn
        .row("SELECT kind, mode FROM _ts_grant WHERE space = ?1", [space.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    Ok(grant.map(|(kind, mode)| {
        if SpaceMode::from_code(mode) == Some(SpaceMode::Private) { SyncMode::Full } else { schema.sync_mode(&kind) }
    }))
}

/// [`Store::syncs_in_full`], on a connection or transaction.
pub(crate) fn syncs_in_full(conn: &Connection, schema: &Schema, space: SpaceId) -> Result<bool, StoreError> {
    Ok(sync_of(conn, schema, space)?.is_some_and(|m| m != SyncMode::Rules))
}

/// Removes from the device each of `keys` that nothing keeps: no subscription holds it, no window lists it, its
/// space isn't synced in full ([`Store::syncs_in_full`]; or its collection is restricted, design §6.3.2: the log
/// never carries it, so only subscriptions keep it), and no local change to it is waiting.
pub(crate) fn drop_unheld(conn: &Connection, schema: &Schema, keys: Vec<Key>) -> Result<ChangeTags, StoreError> {
    let keys: BTreeSet<Key> = keys.into_iter().collect();
    let mut full = std::collections::BTreeMap::new();
    let mut unheld = Vec::with_capacity(keys.len());
    for (space, coll, id) in keys {
        let (s, i) = (space.as_bytes().as_slice(), id.as_bytes().as_slice());
        let held: bool = conn.row(
            "SELECT EXISTS (SELECT 1 FROM _ts_held WHERE space = ?1 AND coll = ?2 AND id = ?3) \
             OR EXISTS (SELECT 1 FROM _ts_listed WHERE space = ?1 AND coll = ?2 AND id = ?3)",
            params![s, coll.0, i],
            |r| r.get(0),
        )?;
        if held {
            continue;
        }
        if !schema.restricted(coll) {
            let in_full = match full.entry(space) {
                std::collections::btree_map::Entry::Occupied(e) => *e.get(),
                std::collections::btree_map::Entry::Vacant(e) => *e.insert(syncs_in_full(conn, schema, space)?),
            };
            if in_full {
                continue;
            }
        }
        unheld.push((space, coll, id));
    }
    drop_unless_pending(conn, schema, unheld)
}

/// Drops records from the device (base and visible state) unless its outbox still changes them.
pub(crate) fn drop_unless_pending(
    conn: &Connection,
    schema: &Schema,
    keys: impl IntoIterator<Item = Key>,
) -> Result<ChangeTags, StoreError> {
    let mut tags = ChangeTags::default();
    let mut pending: std::collections::BTreeMap<SpaceId, BTreeSet<(CollectionId, RecordId)>> =
        std::collections::BTreeMap::new();
    for (space, coll, id) in keys {
        let (s, i) = (space.as_bytes().as_slice(), id.as_bytes().as_slice());
        if let std::collections::btree_map::Entry::Vacant(e) = pending.entry(space) {
            e.insert(
                pending_of(conn, space)?
                    .iter()
                    .flat_map(|cs| cs.ops.iter())
                    .filter_map(|op| op.record().map(|r| (op.collection(), r)))
                    .collect(),
            );
        }
        if pending.get(&space).is_some_and(|p| p.contains(&(coll, id))) {
            continue;
        }
        if let Some(c) = schema.by_id(coll).filter(|c| c.kind != CollectionKind::Kv) {
            conn.exec(&format!("DELETE FROM {} WHERE _space = ?1 AND id = ?2", sqlite::table_name(c)), params![s, i])?;
        }
        conn.exec("DELETE FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3", params![s, coll.0, i])?;
        crate::history::forget_record(conn, space, coll, id)?;
        tags.record(space, coll, id);
    }
    Ok(tags)
}

/// A held record: space, collection, id and its merge state, if the device has one.
type HeldRow = (Vec<u8>, u32, Vec<u8>, Option<Vec<u8>>);

/// Lets go of held records older than their subscription's time window (of subscription `only`, or all).
fn evict_aged(conn: &Connection, schema: &Schema, now_ms: u64, only: Option<u64>) -> Result<ChangeTags, StoreError> {
    let subs: Vec<(i64, u32, i64)> = {
        let mut st = conn.prepare_cached(
            "SELECT sub, since_field, since_window_ms FROM _ts_rule_sub \
             WHERE since_field IS NOT NULL AND (?1 IS NULL OR sub = ?1)",
        )?;
        st.query_map([only.map(sub_id)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?
    };
    let mut drop = Vec::new();
    for (sub, field, window) in subs {
        let cutoff = i64::try_from(now_ms).unwrap_or(i64::MAX).saturating_sub(window);
        let held: Vec<HeldRow> = {
            let mut st = conn.prepare_cached(
                "SELECT h.space, h.coll, h.id, b.state FROM _ts_held h LEFT JOIN _ts_base b \
                 ON b.space = h.space AND b.coll = h.coll AND b.id = h.id WHERE h.sub = ?1",
            )?;
            st.query_map([sub], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?
        };
        for (s, c, i, state) in held {
            let rec: Option<Record> = state.map(|b| dec(&b)).transpose()?;
            let fresh = rec.is_some_and(|r| matches!(r.get(FieldTag(field)), Some(Value::I64(v)) if v >= cutoff));
            if fresh || pinned(conn, &s, c, &i)? {
                continue;
            }
            conn.exec(
                "DELETE FROM _ts_held WHERE sub = ?1 AND space = ?2 AND coll = ?3 AND id = ?4",
                params![sub, s, c, i],
            )?;
            if let (Some(s), Some(i)) = (SpaceId::from_slice(&s), RecordId::from_slice(&i)) {
                drop.push((s, CollectionId(c), i));
            }
        }
    }
    drop_unheld(conn, schema, drop)
}

/// Whether a person pinned the record, so time doesn't evict it.
pub(crate) fn pinned(conn: &Connection, space: &[u8], coll: u32, id: &[u8]) -> Result<bool, StoreError> {
    Ok(conn.row(
        "SELECT EXISTS (SELECT 1 FROM _ts_pin WHERE space = ?1 AND coll = ?2 AND id = ?3)",
        params![space, coll, id],
        |r| r.get(0),
    )?)
}
