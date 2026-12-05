//! Series on the device (design §8b): the chunks of `append` collections that have a parent, one row each in
//! `_ts_series`, keyed by `(space, collection, parent, chunk number, chunk id)`.
//!
//! A chunk is immutable and has no merge state, so it isn't a record: it has no base and overlay copies, no
//! `_meta` and no typed table. Its row holds the packed points as they travel, plus the first and last key
//! (column 0), so a range read decodes only the chunks it overlaps. Our own chunk is visible from its write;
//! a refused one is removed; a series delete removes every chunk of the series at once, ours still pending too
//! (the server refuses those after the delete, see design §9b). The device remembers deleted series in
//! `_ts_series_deleted`, so a chunk the server ordered before a delete, but that arrives after this device deleted
//! the series, stays out too.

use rusqlite::{Connection, OptionalExtension, params};
use teisync_foundation::{Points, RecordId, SeriesKey, SpaceId};
use teisync_merge::{Op, SeriesChunk};
use teisync_schema::{Collection, CollectionKind};

use crate::sql::Cached;
use crate::{ChangeTags, Store, StoreError};

/// Which points of a series to read: keys (column 0) from `from` (inclusive) to `to` (exclusive), at most
/// `limit` points (0: no limit).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SeriesRange {
    /// The lowest key wanted (`None`: from the start).
    pub from: Option<i64>,
    /// The first key not wanted (`None`: to the end).
    pub to: Option<i64>,
    /// The most points to return (0: all). With keys that only go up, read on from the last key plus one.
    pub limit: usize,
}

/// One chunk's points in a range.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SeriesPart {
    /// The chunk's number in its series.
    pub seq: u64,
    /// The points of the chunk that fall in the range, in order.
    pub points: Points,
}

/// What a series read found.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SeriesRead {
    /// The points in the range, chunk by chunk, in series order.
    pub parts: Vec<SeriesPart>,
    /// Whether the limit cut the read short.
    pub more: bool,
}

impl SeriesRead {
    /// How many points it holds.
    pub fn len(&self) -> usize {
        self.parts.iter().map(|p| p.points.len()).sum()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }
}

/// The append collection named `name`, which must have a parent.
pub(crate) fn series_collection<'a>(
    schema: &'a teisync_schema::Schema,
    name: &str,
) -> Result<&'a Collection, StoreError> {
    let c = schema.collection(name).ok_or_else(|| StoreError::Unknown { what: "collection", name: name.into() })?;
    if c.kind != CollectionKind::Append || c.parent.is_none() {
        return Err(StoreError::Invalid(format!("collection `{name}` is not an append collection with a parent")));
    }
    Ok(c)
}

/// Applies a series op (a chunk or a delete) to the device's series table; other ops are left alone. Returns
/// whether `op` was a series op. A chunk this device can't read (damaged points, or a collection this schema
/// doesn't know as a series) is skipped, as every device skips it; so is a chunk of a deleted series.
pub(crate) fn apply(
    conn: &Connection,
    schema: &teisync_schema::Schema,
    space: SpaceId,
    op: &Op,
    tags: &mut ChangeTags,
) -> Result<bool, StoreError> {
    if let Some((key, chunk)) = op.series_chunk() {
        if is_series(schema, key) && !is_deleted(conn, space, key)? && put(conn, space, key, op.record(), chunk)? {
            tags.record(space, key.coll, key.parent);
        }
        return Ok(true);
    }
    if let Op::DeleteSeries { coll, parent } = op {
        let key = SeriesKey { coll: *coll, parent: *parent };
        if delete(conn, space, key)? > 0 {
            tags.record(space, key.coll, key.parent);
        }
        return Ok(true);
    }
    Ok(false)
}

fn is_series(schema: &teisync_schema::Schema, key: SeriesKey) -> bool {
    schema.by_id(key.coll).is_some_and(|c| c.kind == CollectionKind::Append && c.parent.is_some())
}

/// Stores a chunk unless it is there already. Returns whether it was new.
fn put(
    conn: &Connection,
    space: SpaceId,
    key: SeriesKey,
    id: Option<RecordId>,
    chunk: &SeriesChunk,
) -> Result<bool, StoreError> {
    let (Some(id), Ok(points)) = (id, Points::decode(&chunk.points)) else { return Ok(false) };
    let Some((first, last)) = points.key_range() else { return Ok(false) };
    let n = conn.exec(
        "INSERT OR IGNORE INTO _ts_series (space, coll, parent, seq, id, first, last, points) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            space.as_bytes(),
            key.coll.0,
            key.parent.as_bytes(),
            seq_sql(chunk.seq),
            id.as_bytes(),
            first,
            last,
            chunk.points
        ],
    )?;
    Ok(n > 0)
}

/// Deletes every chunk of a series and remembers the series as deleted; returns how many chunks went.
fn delete(conn: &Connection, space: SpaceId, key: SeriesKey) -> Result<usize, StoreError> {
    let k = params![space.as_bytes(), key.coll.0, key.parent.as_bytes()];
    conn.exec("INSERT OR IGNORE INTO _ts_series_deleted (space, coll, parent) VALUES (?1, ?2, ?3)", k)?;
    Ok(conn.exec("DELETE FROM _ts_series WHERE space = ?1 AND coll = ?2 AND parent = ?3", k)?)
}

/// Whether the series was deleted (here, or by a change this device applied).
pub(crate) fn is_deleted(conn: &Connection, space: SpaceId, key: SeriesKey) -> Result<bool, StoreError> {
    Ok(conn
        .row(
            "SELECT 1 FROM _ts_series_deleted WHERE space = ?1 AND coll = ?2 AND parent = ?3",
            params![space.as_bytes(), key.coll.0, key.parent.as_bytes()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Removes the chunks `ops` wrote (a change the server refused, or ops a rewrite replaced). A refused series delete
/// stops hiding the series' chunks from elsewhere (the ones this device had are gone).
pub(crate) fn unwrite(conn: &Connection, space: SpaceId, ops: &[Op], tags: &mut ChangeTags) -> Result<(), StoreError> {
    for op in ops {
        if let Op::DeleteSeries { coll, parent } = op {
            conn.exec(
                "DELETE FROM _ts_series_deleted WHERE space = ?1 AND coll = ?2 AND parent = ?3",
                params![space.as_bytes(), coll.0, parent.as_bytes()],
            )?;
            continue;
        }
        let (Some((key, chunk)), Some(id)) = (op.series_chunk(), op.record()) else { continue };
        let n = conn.exec(
            "DELETE FROM _ts_series WHERE space = ?1 AND coll = ?2 AND parent = ?3 AND seq = ?4 AND id = ?5",
            params![space.as_bytes(), key.coll.0, key.parent.as_bytes(), seq_sql(chunk.seq), id.as_bytes()],
        )?;
        if n > 0 {
            tags.record(space, key.coll, key.parent);
        }
    }
    Ok(())
}

/// The next chunk number of a series on this device: one past the highest it holds.
pub(crate) fn next_seq(conn: &Connection, space: SpaceId, key: SeriesKey) -> Result<u64, StoreError> {
    let max: Option<i64> = conn
        .row(
            "SELECT MAX(seq) FROM _ts_series WHERE space = ?1 AND coll = ?2 AND parent = ?3",
            params![space.as_bytes(), key.coll.0, key.parent.as_bytes()],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(max.map_or(1, |m| (m as u64).saturating_add(1)))
}

/// Chunk numbers are stored as SQLite integers; numbers past `i64::MAX` are clamped (no device makes them).
fn seq_sql(seq: u64) -> i64 {
    i64::try_from(seq).unwrap_or(i64::MAX)
}

impl Store {
    /// Reads a series: the points of `parent` in append collection `coll` whose key falls in `range`, in series
    /// order. Only chunks that overlap the range are decoded.
    pub fn read_series(
        &self,
        space: SpaceId,
        coll: &str,
        parent: RecordId,
        range: SeriesRange,
    ) -> Result<SeriesRead, StoreError> {
        let c = series_collection(&self.schema, coll)?;
        let (from, to) = (range.from.unwrap_or(i64::MIN), range.to);
        if to.is_some_and(|t| t <= from) {
            return Ok(SeriesRead::default());
        }
        let mut st = self.conn.prepare_cached(
            "SELECT seq, points FROM _ts_series WHERE space = ?1 AND coll = ?2 AND parent = ?3 \
             AND last >= ?4 AND first < ?5 ORDER BY seq, id",
        )?;
        let mut rows = st.query(params![space.as_bytes(), c.id.0, parent.as_bytes(), from, to.unwrap_or(i64::MAX)])?;
        let mut out = SeriesRead::default();
        let mut room = if range.limit == 0 { usize::MAX } else { range.limit };
        let keep = |k: i64| k >= from && to.is_none_or(|t| k < t);
        while let Some(row) = rows.next()? {
            let seq = row.get::<_, i64>(0)? as u64;
            let points = Points::decode(&row.get::<_, Vec<u8>>(1)?).map_err(|e| StoreError::Corrupt(e.to_string()))?;
            let wanted = points.keys().filter(|&k| keep(k)).count();
            if wanted == 0 {
                continue;
            }
            if room == 0 {
                // The limit was reached on an earlier chunk, and this one has points in range.
                out.more = true;
                break;
            }
            let picked = if wanted == points.len() && wanted <= room {
                points
            } else {
                let values: Vec<i64> =
                    points.rows().filter(|r| keep(r[0])).take(room).flat_map(|r| r.iter().copied()).collect();
                Points::new(points.columns(), values).map_err(|e| StoreError::Corrupt(e.to_string()))?
            };
            let taken = picked.len();
            room -= taken;
            out.parts.push(SeriesPart { seq, points: picked });
            if taken < wanted {
                out.more = true;
                break;
            }
        }
        Ok(out)
    }
}
