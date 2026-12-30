//! Which changes a record's confirmed state holds, when that state came from the server (design §6.3, §6.5).
//!
//! `_ts_applied` says which changes this device applied. It doesn't say which are in a record whose state the server
//! sent since (a fetch, a snapshot, a window, a bucket): that state replaces what this device had merged.
//!
//! - It may hold changes the log here has yet to bring (a fetch reads the server's head): applied again they would
//!   count twice in a counter, which remembers only the ids of its latest changes.
//! - It may lack changes this device applied before a server restore lost them, whose authors push them again.
//!
//! So `_ts_base` keeps where such a state is from: the log (`as_log`) and the seq in it that it holds every change up
//! to (`as_seq`; NULL: the server didn't say). Seqs start over at a restore, so logs are numbered: 1, and one more
//! after each restore this device noticed. `_ts_applied` keeps the last log it met each change in (`log`). [`stand`]
//! compares the two. Every change of the server's log from `as_log` on that this device met is in the record: up to
//! `as_seq` the server put it there, past it this device did. (One of its own may have applied before that state came,
//! without it: it applies again when the log brings it. And an answer from before what a record held as it left the
//! device isn't taken: `_ts_space.own_seq`, [`reached`].)
//!
//! A private space's server can't fold changes into a record: there `_ts_owed` says what a record lacks, and it is made
//! again only from changes this device applied or keeps, so the log brings the rest.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{ChangeId, CollectionId, RecordId, Seq, SpaceId, Stamp};
use teisync_merge::{ChangeSet, Counted, Op, Record};
use teisync_schema::Schema;

use crate::codec::enc;
use crate::sql::Cached;
use crate::store::{Missing, apply_missing, kinds, load_base, meta, set_meta};
use crate::{ChangeTags, StoreError, recent};

/// The `_ts_meta` key of the number of the server's log this device reads.
const LOG: &str = "server_log";

/// Records, by collection and id.
pub(crate) type Records = BTreeSet<(CollectionId, RecordId)>;

/// The number of the server's log this device reads.
pub(crate) fn log(conn: &Connection) -> Result<i64, StoreError> {
    Ok(meta(conn, LOG)?.and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok()).map_or(1, i64::from_be_bytes))
}

/// The server was restored: from here on this device reads another log.
pub(crate) fn next_log(conn: &Connection) -> Result<(), StoreError> {
    set_meta(conn, LOG, &log(conn)?.saturating_add(1).to_be_bytes())
}

/// Notes that this device applied the change `space`'s log has at `seq`, maybe before the log reached it (its own
/// changes apply as the server takes them).
pub(crate) fn note_reached(conn: &Connection, space: SpaceId, seq: Seq) -> Result<(), StoreError> {
    conn.exec(
        "UPDATE _ts_space SET own_seq = ?2 WHERE space = ?1 AND applied_seq < ?2 AND own_seq < ?2",
        params![space.as_bytes(), sql(seq)],
    )?;
    Ok(())
}

/// The highest seq of `space`'s log whose change this device applied.
pub(crate) fn reached(conn: &Connection, space: SpaceId) -> Result<Seq, StoreError> {
    let seq: Option<i64> = conn
        .row("SELECT max(applied_seq, own_seq) FROM _ts_space WHERE space = ?1", [space.as_bytes()], |r| r.get(0))
        .optional()?;
    Ok(Seq(seq.and_then(|s| u64::try_from(s).ok()).unwrap_or(0)))
}

/// Saves `rec` as the server sent it, holding every change of its log up to `seq` (`None`: it didn't say).
pub(crate) fn save(conn: &Connection, space: SpaceId, rec: &Record, seq: Option<Seq>) -> Result<(), StoreError> {
    conn.exec(
        "INSERT INTO _ts_base (space, coll, id, state, as_log, as_seq) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT (space, coll, id) DO UPDATE SET state = excluded.state, as_log = excluded.as_log, \
         as_seq = excluded.as_seq",
        params![space.as_bytes(), rec.coll.0, rec.id.as_bytes(), enc(rec)?, log(conn)?, seq.map(sql)],
    )?;
    if let Some(seq) = seq {
        // It may be the first this device has of the space: rows of a subscription.
        conn.exec(
            "INSERT INTO _ts_space (space, sent_seq) VALUES (?1, ?2) ON CONFLICT (space) DO UPDATE \
             SET sent_seq = excluded.sent_seq WHERE sent_seq < excluded.sent_seq",
            params![space.as_bytes(), sql(seq)],
        )?;
    }
    if rec.holds_unknown() { crate::unknown::note_record(conn, space, rec) } else { Ok(()) }
}

fn sql(seq: Seq) -> i64 {
    i64::try_from(seq.0).unwrap_or(i64::MAX)
}

/// Whether a record's confirmed state holds a change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Stand {
    /// It does, or the record isn't here to hold it.
    Holds,
    /// It doesn't.
    Lacks,
    /// Not known: applying it again changes nothing if it does, except in a counter that may have folded it.
    Unsure,
}

/// How a record held here stands to the change the log has at `seq`. `met`: the last log this device met that change
/// in, `None` for one it never applied (0: before it kept that).
pub(crate) fn stand(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    (coll, id): (CollectionId, RecordId),
    seq: Seq,
    met: Option<i64>,
) -> Result<Stand, StoreError> {
    let from: Option<(Option<i64>, Option<i64>)> = conn
        .row(
            "SELECT as_log, as_seq FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3",
            params![space.as_bytes(), coll.0, id.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match (from, met) {
        // Not here: whoever creates it applies.
        (None | Some((None, _)), None) => Stand::Lacks,
        (None, Some(_)) => Stand::Holds,
        // Made here from the log. One this device fetched before it kept where from may lack what it met before then.
        (Some((None, _)), Some(met)) => {
            if met == 0 && recent::sent_whole(conn, schema, space, coll)? {
                Stand::Unsure
            } else {
                Stand::Holds
            }
        }
        (Some((Some(from), upto)), met) => {
            let now = log(conn)?;
            if from == now && upto.is_some_and(|u| sql(seq) <= u) {
                return Ok(Stand::Holds);
            }
            match met {
                // Its own change, which it applied as the server took it, before or after this state came.
                Some(met) if met == from && from == now => Stand::Unsure,
                Some(met) if met >= from => Stand::Holds,
                // From before devices kept this: met in log 1 or before it, before or after a state from log 1 came.
                Some(met) if upto.is_none() || (met == 0 && from == 1 && from < now) => Stand::Unsure,
                _ => Stand::Lacks,
            }
        }
    })
}

/// The record op `op` writes; `None` for the others (a kv entry, a series' chunks: applied again they change nothing).
pub(crate) fn record_of(op: &Op) -> Option<(CollectionId, RecordId)> {
    op.record().filter(|_| op.series_chunk().is_none() && !op.is_unknown()).map(|id| (op.collection(), id))
}

/// Whether the record `op` writes holds its change already, which the log has at `seq` and this device never applied:
/// the server sent the record's state from past it.
pub(crate) fn holds(conn: &Connection, schema: &Schema, space: SpaceId, op: &Op, seq: Seq) -> Result<bool, StoreError> {
    Ok(match record_of(op) {
        Some(rec) => stand(conn, schema, space, rec, seq, None)? == Stand::Holds,
        None => false,
    })
}

/// Applies the change the log has at `seq`, which this device last met in log `met`, to the records here that lack it
/// (and to no other it touches): the server sent their state since, from a log that lost it.
pub(crate) fn apply_lacking(
    conn: &Connection,
    schema: &Schema,
    space: SpaceId,
    seq: Seq,
    cs: &ChangeSet,
    met: i64,
    now_ms: u64,
) -> Result<ChangeTags, StoreError> {
    let mut tags = ChangeTags::default();
    let touched: Records = cs.ops.iter().filter_map(|op| recent::target(schema, op)).collect();
    for (coll, id) in touched {
        let stand = stand(conn, schema, space, (coll, id), seq, Some(met))?;
        if stand == Stand::Holds {
            continue;
        }
        let ops = || cs.ops.iter().filter(|op| recent::target(schema, op) == Some((coll, id)));
        let mut counted = Counted::default();
        if stand == Stand::Unsure
            && let Some(rec) = load_base(conn, space, coll, id)?
        {
            counted = Counted::maybe_in(&rec, cs.change_id);
            let (kind_of, policy) = kinds(schema, coll);
            let (mut with, mut once) = (rec.clone(), counted.clone());
            for op in ops() {
                let stamp = Stamp::new(cs.hlc, cs.device_id);
                let _ = with.apply_op(op, stamp, cs.change_id, Some(seq), &kind_of, policy, &mut once);
            }
            if with == rec {
                continue;
            }
        }
        let mut before = crate::history::Before::confirmed(false);
        for op in ops() {
            before.note(conn, schema, space, op)?;
        }
        let claims = crate::claims::Watch::before(conn, schema, space, ops())?;
        let missing = Missing { coll, id, whole: true, counted };
        apply_missing(conn, schema, space, seq, cs, missing, &mut tags)?;
        before.record(conn, schema, space, cs.change_id, Stamp::new(cs.hlc, cs.device_id), now_ms)?;
        claims.after(conn, space, cs, (mine(conn, cs)?, false), now_ms, &mut tags)?;
    }
    Ok(tags)
}

/// Whether this device wrote `cs`.
fn mine(conn: &Connection, cs: &ChangeSet) -> Result<bool, StoreError> {
    Ok(meta(conn, "device_id")?.is_some_and(|d| d == cs.device_id.as_bytes()))
}

/// This device's changes going again after a server restore that a record as it is here lacks: they show on top of it
/// until the server takes them, like those a snapshot replaced ([`crate::store::pending_of`] has these).
#[derive(Default)]
pub(crate) struct Queued(BTreeMap<i64, Vec<ChangeSet>>);

impl Queued {
    /// Those that record `id` of `coll` lacks, oldest first.
    pub(crate) fn of(
        &mut self,
        conn: &Connection,
        space: SpaceId,
        (coll, id): (CollectionId, RecordId),
    ) -> Result<&[ChangeSet], StoreError> {
        let from: Option<i64> = conn
            .row(
                "SELECT as_log FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3 AND as_log > 1",
                params![space.as_bytes(), coll.0, id.as_bytes()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(from) = from else { return Ok(&[]) };
        if let std::collections::btree_map::Entry::Vacant(e) = self.0.entry(from) {
            e.insert(crate::restore::queued_before(conn, space, from)?);
        }
        Ok(self.0.get(&from).map_or(&[], Vec::as_slice))
    }
}

/// Where this device's changes that the server may have taken without its answer here (`_ts_outbox`, `_ts_repush`) may
/// be in its log, to tell whether a state the server sent holds one: applied on top, it would count twice in a counter
/// that forgot its id.
#[derive(Default)]
pub(crate) struct Places(Option<BTreeMap<ChangeId, Place>>);

#[derive(Clone, Copy)]
enum Place {
    /// Going again after a server restore. A restored server keeps the seqs of what its backup had, so the change is at
    /// `seq`, where the log before had it (`None`: not known), unless the restored log has another there (`gone`); or
    /// past `sent`, the furthest this device knew that log as it pushed the change again.
    Again { seq: Option<i64>, gone: bool, sent: Option<i64> },
    /// In the outbox, pushed to this server when this device knew its log up to there: it is past it.
    Sent(i64),
    /// In the outbox, and pushed before a server restore, or before devices kept how far they knew the log.
    Unknown,
}

impl Place {
    /// Whether a state from log `from` as of `upto` (`None`: the server didn't say) may hold the change. `now`: the
    /// number of the server's log.
    fn may_be_in(self, from: i64, upto: Option<i64>, now: i64) -> bool {
        let as_of = upto.unwrap_or(i64::MAX);
        match self {
            Self::Again { seq, gone, sent } => {
                from != now || (!gone && seq.is_none_or(|s| s <= as_of)) || sent.is_some_and(|at| at < as_of)
            }
            Self::Sent(known) => from == now && known < as_of,
            Self::Unknown => true,
        }
    }
}

impl Places {
    /// Where `change` counts no more on top of `state`, the confirmed state of a record: while that may hold it, in a
    /// counter that forgot its older changes.
    pub(crate) fn counted(
        &mut self,
        conn: &Connection,
        space: SpaceId,
        state: &Record,
        change: ChangeId,
    ) -> Result<Counted, StoreError> {
        let places = match &mut self.0 {
            Some(p) => p,
            none => none.insert(places(conn, space, None)?),
        };
        Ok(match places.get(&change) {
            Some(p) if may_hold(conn, space, (state.coll, state.id), *p)? => Counted::maybe_in(state, change),
            _ => Counted::default(),
        })
    }
}

/// The records `ops` of this device's `change` write whose confirmed state may hold it, before the server's answer.
pub(crate) fn maybe_holding(
    conn: &Connection,
    space: SpaceId,
    change: ChangeId,
    ops: &[Op],
) -> Result<Records, StoreError> {
    let mut out = Records::new();
    if let Some(place) = places(conn, space, Some(change))?.remove(&change) {
        for rec in ops.iter().filter_map(record_of).collect::<Records>() {
            if may_hold(conn, space, rec, place)? {
                out.insert(rec);
            }
        }
    }
    Ok(out)
}

/// Whether the confirmed state of a record may hold the change at `place`. Not one made here, of what this device
/// applied.
fn may_hold(
    conn: &Connection,
    space: SpaceId,
    (coll, id): (CollectionId, RecordId),
    place: Place,
) -> Result<bool, StoreError> {
    let from: Option<(i64, Option<i64>)> = conn
        .row(
            "SELECT as_log, as_seq FROM _ts_base WHERE space = ?1 AND coll = ?2 AND id = ?3 AND as_log IS NOT NULL",
            params![space.as_bytes(), coll.0, id.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match from {
        Some((from, upto)) => place.may_be_in(from, upto, log(conn)?),
        None => false,
    })
}

/// Where the changes of `space` waiting for the server's answer may be, or only `change`.
fn places(
    conn: &Connection,
    space: SpaceId,
    change: Option<ChangeId>,
) -> Result<BTreeMap<ChangeId, Place>, StoreError> {
    let mut out = BTreeMap::new();
    let mut read = |sql: &str, place: &dyn Fn(&rusqlite::Row<'_>) -> rusqlite::Result<Place>| {
        let mut st = match change {
            Some(_) => conn.prepare_cached(&format!("{sql} AND change_id = ?2"))?,
            None => conn.prepare_cached(sql)?,
        };
        let row = |r: &rusqlite::Row<'_>| Ok((r.get::<_, Vec<u8>>(0)?, place(r)?));
        let rows = match change {
            Some(c) => st.query_map(params![space.as_bytes(), c.as_bytes()], row)?.collect::<Result<Vec<_>, _>>()?,
            None => st.query_map([space.as_bytes()], row)?.collect::<Result<Vec<_>, _>>()?,
        };
        for (id, place) in rows {
            out.insert(ChangeId::from_slice(&id).ok_or_else(|| StoreError::Corrupt("change id".into()))?, place);
        }
        Ok::<(), StoreError>(())
    };
    read("SELECT change_id, seq, gone, sent FROM _ts_repush WHERE space = ?1", &|r| {
        Ok(Place::Again { seq: r.get(1)?, gone: r.get(2)?, sent: r.get(3)? })
    })?;
    read("SELECT change_id, known FROM _ts_outbox WHERE space = ?1 AND sent IS NOT NULL", &|r| {
        Ok(r.get::<_, Option<i64>>(1)?.map_or(Place::Unknown, Place::Sent))
    })?;
    Ok(out)
}

/// The furthest this device knows the server's log of `space`: by the changes it applied, and the states it was sent.
/// Read at each push: it takes no look at the records.
pub(crate) fn furthest(conn: &Connection, space: &[u8]) -> Result<i64, StoreError> {
    let seq = conn
        .row("SELECT max(applied_seq, own_seq, sent_seq) FROM _ts_space WHERE space = ?1", [space], |r| r.get(0))
        .optional()?;
    Ok(seq.unwrap_or(0))
}
