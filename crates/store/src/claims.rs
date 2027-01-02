//! `first_wins` claims this device lost (design §4.2). The server's order decides a `first_wins` field: the
//! lowest seq wins. When one of this device's changes comes back with its seq and the field holds another change's
//! value, or a change ordered before it arrives later (an ack runs ahead of the stream, a change waits in
//! quarantine), the claim is lost: the store notes it, names the change in [`ChangeTags::lost_claims`] and lists it
//! in [`Store::lost_claims`] until the app dismisses it.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};
use teisync_foundation::{ChangeId, CollectionId, DeviceId, FieldTag, RecordId, Seq, SpaceId, Value};
use teisync_merge::{ChangeSet, FieldState, MergeKind, Op, Record};
use teisync_schema::Schema;

use crate::codec::{dec, enc};
use crate::sql::Cached;
use crate::store::{kinds, load_base, meta, pending_of, rebuild_records, save_base};
use crate::{ChangeTags, Store, StoreError};

/// A `first_wins` write of this device that lost to an earlier one in the server's order, as
/// [`Store::lost_claims`] lists it.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub struct LostClaim {
    /// The change that made the claim: the id a write returned, or a new one if it was refused and went again
    /// ([`Store::write`]).
    pub change: ChangeId,
    /// The space.
    pub space: SpaceId,
    /// The collection, by name.
    pub collection: String,
    /// The record.
    pub id: RecordId,
    /// The field, by name.
    pub field: String,
    /// The value this device claimed.
    pub value: Value,
    /// The value the field holds: the winning claim, when this device found out.
    pub winner: Value,
    /// When this device found out, in milliseconds since the Unix epoch.
    pub at_ms: u64,
}

/// A `first_wins` field of a record.
type Key = (CollectionId, RecordId, FieldTag);

/// A field's winning claim: the change, its device, and the value.
type Winner = (ChangeId, DeviceId, Value);

fn winner(state: Option<&FieldState>) -> Option<Winner> {
    match state? {
        FieldState::Claim { change, stamp, value, .. } => Some((*change, stamp.device, value.clone())),
        _ => None,
    }
}

/// The `first_wins` fields a change claims (non-null writes), with the value it claims.
fn claims(schema: &Schema, ops: &[&Op]) -> BTreeMap<Key, Value> {
    let mut out = BTreeMap::new();
    let first = |coll: CollectionId, tag: FieldTag| {
        schema.by_id(coll).and_then(|c| c.merge_kind(tag)) == Some(MergeKind::FirstWins)
    };
    for op in ops {
        let written: Vec<(FieldTag, &Value)> = match op {
            Op::Create { fields, .. } => fields.iter().map(|(t, v)| (*t, v)).collect(),
            Op::Set { tag, value, .. } => vec![(*tag, value)],
            _ => continue,
        };
        let Some(rec) = op.record() else { continue };
        for (tag, value) in written.into_iter().filter(|(t, v)| !v.is_null() && first(op.collection(), *t)) {
            // One change writing a field twice: its first value stands.
            out.entry((op.collection(), rec, tag)).or_insert_with(|| value.clone());
        }
    }
    out
}

/// The confirmed winners of the `first_wins` fields a change claims, read before it applies to the base.
pub(crate) struct Watch {
    claims: BTreeMap<Key, Value>,
    before: BTreeMap<Key, Option<Winner>>,
}

impl Watch {
    /// Reads the winners of the fields `ops` claim; empty when they claim none.
    pub(crate) fn before<'a>(
        conn: &Connection,
        schema: &Schema,
        space: SpaceId,
        ops: impl IntoIterator<Item = &'a Op>,
    ) -> Result<Self, StoreError> {
        let ops: Vec<&Op> = ops.into_iter().collect();
        let claims = claims(schema, &ops);
        let mut before = BTreeMap::new();
        for key in claims.keys() {
            before.insert(
                *key,
                winner(load_base(conn, space, key.0, key.1)?.as_ref().and_then(|r| r.fields.get(&key.2))),
            );
        }
        Ok(Self { claims, before })
    }

    /// The records whose claims the change touched.
    pub(crate) fn records(&self) -> BTreeSet<(CollectionId, RecordId)> {
        self.claims.keys().map(|(c, r, _)| (*c, *r)).collect()
    }

    /// Notes the claims of this device that `cs` (sequenced, now in the base) lost: its own, if `ours` and a field
    /// holds another value; otherwise one of this device's that held a field before `cs` took it with another
    /// value. A field holding the value claimed (this device's earlier claim of it, say) is no loss. `again`: `cs`
    /// was applied before and is met again (the stream after its ack, a log read again), so only a winner that
    /// changes now is news: a loss the app was told of (and may have dismissed) isn't told again.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn after(
        self,
        conn: &Connection,
        space: SpaceId,
        cs: &ChangeSet,
        (ours, again): (bool, bool),
        now_ms: u64,
        tags: &mut ChangeTags,
    ) -> Result<(), StoreError> {
        if self.claims.is_empty() {
            return Ok(());
        }
        let me = meta(conn, "device_id")?.and_then(|b| DeviceId::from_slice(&b));
        for ((coll, rec, tag), value) in &self.claims {
            let now = winner(load_base(conn, space, *coll, *rec)?.as_ref().and_then(|r| r.fields.get(tag)));
            let Some((holder, _, held)) = now else { continue };
            let before = self.before.get(&(*coll, *rec, *tag)).and_then(Option::as_ref);
            if again && before.is_some_and(|(was, _, _)| *was == holder) {
                continue;
            }
            let lost = if ours {
                (holder != cs.change_id && held != *value).then(|| (cs.change_id, value.clone()))
            } else {
                match before {
                    Some((was, by, v)) if Some(*by) == me && *was != holder && held != *v => Some((*was, v.clone())),
                    _ => None,
                }
            };
            let Some((change, claimed)) = lost else { continue };
            // Noted once: a change met again (a log read again) doesn't tell the app twice.
            let new = conn.exec(
                "INSERT OR IGNORE INTO _ts_lost_claim (change_id, coll, id, tag, space, claimed, winner, at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    change.as_bytes(),
                    coll.0,
                    rec.as_bytes(),
                    tag.0,
                    space.as_bytes(),
                    enc(&claimed)?,
                    enc(&held)?,
                    i64::try_from(now_ms).unwrap_or(i64::MAX)
                ],
            )?;
            if new > 0 {
                tags.lost_claims.insert(change);
            }
        }
        Ok(())
    }
}

/// A change this device applied before, met again at `seq` (a log read again after a server restore, or the
/// stream bringing a change its ack applied): its claims take that seq in the confirmed state, and what the device
/// shows of their records is redone. A claim of this device's that this loses is noted.
pub(crate) fn resequence(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    cs: &ChangeSet,
    seq: Seq,
    now_ms: u64,
) -> Result<ChangeTags, StoreError> {
    let mut tags = ChangeTags::default();
    let watch = Watch::before(conn, schema, space, &cs.ops)?;
    if watch.claims.is_empty() {
        return Ok(tags);
    }
    let recs = watch.records();
    for (coll, id) in &recs {
        let Some(mut rec) = load_base(conn, space, *coll, *id)? else { continue };
        let (kind_of, _) = kinds(schema, *coll);
        rec.sequence_claims(cs, seq, &kind_of);
        save_base(conn, space, &rec)?;
    }
    let ours = meta(conn, "device_id")?.and_then(|b| DeviceId::from_slice(&b)) == Some(cs.device_id);
    watch.after(conn, space, cs, (ours, true), now_ms, &mut tags)?;
    tags.merge(rebuild_records(conn, schema, space, &pending_of(conn, space)?, recs)?);
    Ok(tags)
}

/// Makes every `first_wins` claim in the confirmed state pending again, and what the device shows of their records
/// with it: the server was restored, and the log read again gives them their seqs anew ([`resequence`]).
pub(crate) fn unsequence(conn: &Connection, schema: &Schema) -> Result<(), StoreError> {
    let colls: Vec<CollectionId> = schema
        .collections
        .values()
        .filter(|c| c.fields.values().any(|f| f.merge == MergeKind::FirstWins))
        .map(|c| c.id)
        .collect();
    for coll in colls {
        let rows: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut st = conn.prepare("SELECT space, state FROM _ts_base WHERE coll = ?1")?;
            let rows = st.query_map([coll.0], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut touched: BTreeMap<SpaceId, BTreeSet<(CollectionId, RecordId)>> = BTreeMap::new();
        for (space, state) in rows {
            let space = SpaceId::from_slice(&space).ok_or_else(|| StoreError::Corrupt("space id".into()))?;
            let mut rec: Record = dec(&state)?;
            if rec.unsequence_claims() {
                save_base(conn, space, &rec)?;
                touched.entry(space).or_default().insert((rec.coll, rec.id));
            }
        }
        for (space, recs) in touched {
            rebuild_records(conn, schema, space, &pending_of(conn, space)?, recs)?;
        }
    }
    Ok(())
}

impl Store {
    /// The `first_wins` writes of this device that lost to an earlier one in the server's order (design §4.2),
    /// oldest first, so the app can tell the person ("that name was taken"). [`ChangeTags::lost_claims`] names the
    /// changes as it happens; each stays listed until [`Store::dismiss_lost_claims`]. A claim is decided once the
    /// server has ordered its change: one still pending shows as written, tentatively.
    pub fn lost_claims(&self) -> Result<Vec<LostClaim>, StoreError> {
        let mut st = self.conn.prepare_cached(
            "SELECT change_id, space, coll, id, tag, claimed, winner, at_ms FROM _ts_lost_claim \
             ORDER BY at_ms, change_id, coll, id, tag",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, u32>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, u32>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, Vec<u8>>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        let corrupt = |what: &str| StoreError::Corrupt(what.into());
        rows.map(|row| {
            let (change, space, coll, id, tag, claimed, held, at_ms) = row?;
            let c = self.schema.by_id(CollectionId(coll));
            Ok(LostClaim {
                change: ChangeId::from_slice(&change).ok_or_else(|| corrupt("change id"))?,
                space: SpaceId::from_slice(&space).ok_or_else(|| corrupt("space id"))?,
                collection: c.map_or_else(|| coll.to_string(), |c| c.name.clone()),
                id: RecordId::from_slice(&id).ok_or_else(|| corrupt("record id"))?,
                field: c
                    .and_then(|c| c.field_by_tag(FieldTag(tag)))
                    .map_or_else(|| tag.to_string(), |f| f.name.clone()),
                value: dec(&claimed)?,
                winner: dec(&held)?,
                at_ms: u64::try_from(at_ms).unwrap_or(0),
            })
        })
        .collect()
    }

    /// Takes the claims of `changes` off [`Store::lost_claims`] once the app has told the person. Changes not
    /// listed are skipped.
    pub fn dismiss_lost_claims(&mut self, changes: &[ChangeId]) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        for c in changes {
            tx.exec("DELETE FROM _ts_lost_claim WHERE change_id = ?1", [c.as_bytes()])?;
        }
        tx.commit()?;
        Ok(())
    }
}
