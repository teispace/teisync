//! Series on the server (design §9b): reading the chunks its index points at, decoded from the log, and
//! appending a chunk as the server (an app's backend seeding a track).
//!
//! The server keeps no unpacked points: `series_chunks` lists the changes that hold a series' chunks, and each
//! change's stored body holds the packed points. Only readable and server spaces can be read this way; a private
//! space's chunks are sealed.

use std::collections::VecDeque;

use teisync_foundation::{ErrorKind, Points, RecordId, Seq, SeriesKey, SpaceId, TenantId};
use teisync_merge::{ChangeSet, Op, SeriesChunk};
use teisync_storage::{Limit, RecordKey, SeriesChunkRow, SpaceMode, StoreError, SyncStore};

use crate::{CoreError, Pushed, Server};

/// Index rows read per page.
pub(crate) const INDEX_PAGE: u32 = 500;

/// Which points of a series to read: keys (column 0) from `from` (inclusive) to `to` (exclusive), at most `limit`
/// points (0: no limit). The same range a device reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SeriesRange {
    /// The lowest key wanted (`None`: from the start).
    pub from: Option<i64>,
    /// The first key not wanted (`None`: to the end).
    pub to: Option<i64>,
    /// The most points to return (0: all).
    pub limit: usize,
}

/// One chunk's points in a range.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SeriesPart {
    /// The chunk's number in its series.
    pub seq: u64,
    /// The chunk's id (two devices writing offline may repeat a number; the id orders them).
    pub id: RecordId,
    /// The log position of the change that holds it.
    pub change: Seq,
    /// The chunk's points in the range, in order.
    pub points: Points,
}

/// What a series read found: the points in the range, chunk by chunk in series order (`(number, id)`, as devices
/// order them), and `more` when the limit cut it short (read on from the last key plus one).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SeriesRead {
    /// The parts, in series order.
    pub parts: Vec<SeriesPart>,
    /// Whether the limit cut the read short.
    pub more: bool,
}

/// What a server append wrote.
#[derive(Clone, PartialEq, Debug)]
pub struct SeriesAppended {
    /// The chunk's number in its series.
    pub seq: u64,
    /// The chunk's id.
    pub id: RecordId,
    /// The log position of the change that holds it.
    pub change: Seq,
    /// The push, to publish to the space's devices.
    pub pushed: Pushed,
}

/// The stored bytes of the changes a fetch reads at a time of series that don't fit one answer.
pub const SERIES_PART_BYTES: u64 = 1 << 20;

/// The series of a fetch's first record when they are more than one answer holds in memory
/// ([`Server::rest_of_series`]).
#[derive(Clone, Debug)]
pub struct SeriesRest {
    series: VecDeque<SeriesWalk>,
    /// Changes past it are left out (a device pulls those), so every read of the rest finds the same.
    upto: Seq,
}

impl SeriesRest {
    pub(crate) fn new(series: impl IntoIterator<Item = SeriesKey>, upto: Seq) -> Self {
        Self { series: series.into_iter().map(SeriesWalk::new).collect(), upto }
    }
}

/// A read of a series on its way ([`Server::walk_series`]).
#[derive(Clone, Debug)]
pub(crate) struct SeriesWalk {
    series: SeriesKey,
    /// Where the index's next page starts.
    after: Option<(u64, Seq)>,
    /// Index rows whose changes aren't read yet; `read` once no page of them is left.
    rows: VecDeque<SeriesChunkRow>,
    read: bool,
    /// Chunks read, in series order, that one still to be read may come before.
    ahead: Vec<SeriesPart>,
}

impl SeriesWalk {
    pub(crate) const fn new(series: SeriesKey) -> Self {
        Self { series, after: None, rows: VecDeque::new(), read: false, ahead: Vec::new() }
    }
}

impl<S: SyncStore> Server<S> {
    /// Reads a series of a readable or server space from the log: the chunks the series index lists, decoded,
    /// with their points in `range`. It reads the changes the index holds for the series (one per chunk write) from the
    /// first until it has its points, so a whole read costs about what a device's first download of the series does, and
    /// holds little more than it returns. A private space's chunks are sealed:
    /// [`ErrorKind::Forbidden`]. A deleted series reads empty.
    pub async fn read_series(
        &self,
        tenant: TenantId,
        space: SpaceId,
        series: SeriesKey,
        range: SeriesRange,
    ) -> Result<SeriesRead, CoreError> {
        let info = self
            .store
            .space(tenant, space)
            .await?
            .ok_or_else(|| CoreError::Refused(ErrorKind::NotFound, "no such space".into()))?;
        if info.mode == SpaceMode::Private {
            return Err(CoreError::Refused(
                ErrorKind::Forbidden,
                "a private space's series is sealed; only its members can read it".into(),
            ));
        }
        let (from, to) = (range.from.unwrap_or(i64::MIN), range.to);
        if to.is_some_and(|t| t <= from) {
            return Ok(SeriesRead::default());
        }
        let keep = |k: i64| k >= from && to.is_none_or(|t| k < t);
        let mut out = SeriesRead::default();
        let mut room = if range.limit == 0 { usize::MAX } else { range.limit };
        let mut walk = SeriesWalk::new(series);
        while let Some(parts) = self.walk_series(tenant, space, &mut walk, &keep, room).await? {
            for mut part in parts {
                let wanted = part.points.keys().filter(|&k| keep(k)).count();
                if room == 0 {
                    out.more = true;
                    return Ok(out);
                }
                if wanted < part.points.len() || wanted > room {
                    let values: Vec<i64> =
                        part.points.rows().filter(|r| keep(r[0])).take(room).flat_map(|r| r.iter().copied()).collect();
                    part.points =
                        Points::new(part.points.columns(), values).map_err(|_| CoreError::Corrupt(part.change))?;
                }
                let taken = part.points.len();
                room -= taken;
                out.parts.push(part);
                if taken < wanted {
                    out.more = true;
                    return Ok(out);
                }
            }
        }
        Ok(out)
    }

    /// The next change in the index of `walk`'s series.
    async fn next_indexed(
        &self,
        tenant: TenantId,
        space: SpaceId,
        walk: &mut SeriesWalk,
    ) -> Result<Option<SeriesChunkRow>, CoreError> {
        if walk.rows.is_empty() && !walk.read {
            let page = self.store.series_chunks(tenant, space, walk.series, walk.after, INDEX_PAGE).await?;
            walk.read = page.len() < INDEX_PAGE as usize;
            walk.after = page.last().map(|r| (r.seq, r.change));
            walk.rows = page.into();
        }
        Ok(walk.rows.pop_front())
    }

    /// The next changes that hold chunks of the series in `rest`, with nothing else of theirs, for a fetch: about
    /// [`SERIES_PART_BYTES`] as stored, the first change whatever its size. `None` when there are no more.
    pub async fn rest_of_series(
        &self,
        tenant: TenantId,
        space: SpaceId,
        rest: &mut SeriesRest,
    ) -> Result<Option<Vec<(Seq, ChangeSet)>>, CoreError> {
        let mut out = Vec::new();
        let mut bytes = 0;
        while let Some(walk) = rest.series.front_mut() {
            let Some(row) = self.next_indexed(tenant, space, walk).await? else {
                rest.series.pop_front();
                continue;
            };
            if row.change > rest.upto {
                continue;
            }
            if bytes > 0 && bytes + row.bytes > SERIES_PART_BYTES {
                walk.rows.push_front(row);
                break;
            }
            // Only the chunks of this series go: nothing else of the change is the reader's to see.
            // (A schema with series keeps the log whole, so an indexed change is never pruned.)
            if let Some(mut set) = self.indexed_change(tenant, space, &row).await? {
                bytes += row.bytes;
                set.ops.retain(|op| op.series_chunk().is_some_and(|(k, _)| k == walk.series));
                if !set.ops.is_empty() {
                    out.push((row.change, set));
                }
            }
        }
        Ok((!out.is_empty() || !rest.series.is_empty()).then_some(out))
    }

    /// The next chunks of `walk` with points in the range `keep`, in series order; `None` at the end. It holds the
    /// chunks of one number at a time (the index is in the order of the lowest number each change holds), and of those
    /// no more than have `most` points and one after them.
    pub(crate) async fn walk_series(
        &self,
        tenant: TenantId,
        space: SpaceId,
        walk: &mut SeriesWalk,
        keep: &(impl Fn(i64) -> bool + Sync),
        most: usize,
    ) -> Result<Option<Vec<SeriesPart>>, CoreError> {
        loop {
            let Some(row) = self.next_indexed(tenant, space, walk).await? else {
                let rest = std::mem::take(&mut walk.ahead);
                return Ok((!rest.is_empty()).then_some(rest));
            };
            // This change and those after it hold no chunk numbered below its row: the ones read that are, are next.
            let known = walk.ahead.partition_point(|p| p.seq < row.seq);
            let rest = walk.ahead.split_off(known);
            let next = std::mem::replace(&mut walk.ahead, rest);
            if let Some(set) = self.indexed_change(tenant, space, &row).await? {
                for op in &set.ops {
                    let Some((key, chunk)) = op.series_chunk() else { continue };
                    let (true, Some(id)) = (key == walk.series, op.record()) else { continue };
                    // A chunk that doesn't unpack is skipped, as every device skips it.
                    let Ok(points) = Points::decode(&chunk.points) else { continue };
                    if points.keys().any(keep) {
                        walk.ahead.push(SeriesPart { seq: chunk.seq, id, change: row.change, points });
                    }
                }
                walk.ahead.sort_by_key(|p| (p.seq, p.id));
                let mut points = 0;
                let enough = walk.ahead.iter().position(|p| {
                    let before = points;
                    points += p.points.keys().filter(|&k| keep(k)).count();
                    before >= most
                });
                walk.ahead.truncate(enough.map_or(usize::MAX, |n| n + 1));
            }
            if !next.is_empty() {
                return Ok(Some(next));
            }
        }
    }

    /// Appends `points` to a series of a readable or server space as one chunk, written as the tenant's server
    /// device the way [`Server::write_as_server`] writes (publish the result like a device's push). The chunk is
    /// numbered one past the series' last chunk on the server; two appends at once, or a device writing offline,
    /// may repeat a number, which readers order by `(number, chunk id)` as they do for two devices. Under a
    /// schema the parent must be a live record of the parent collection. A private space's series is sealed:
    /// [`ErrorKind::Forbidden`]. An unknown space or parent, or a deleted series: [`ErrorKind::NotFound`].
    pub async fn append_series(
        &self,
        tenant: TenantId,
        space: SpaceId,
        series: SeriesKey,
        points: &Points,
    ) -> Result<SeriesAppended, CoreError> {
        let info = self
            .store
            .space(tenant, space)
            .await?
            .ok_or_else(|| CoreError::Refused(ErrorKind::NotFound, "no such space".into()))?;
        if info.mode == SpaceMode::Private {
            return Err(CoreError::Refused(
                ErrorKind::Forbidden,
                "a private space's series is sealed; only its members can write it".into(),
            ));
        }
        if let Some(parent) = self.series_parent(series) {
            let rows = self.store.records(tenant, space, &[parent]).await?;
            if rows.first().and_then(Option::as_ref).is_none_or(|r| r.deleted) {
                return Err(CoreError::Refused(ErrorKind::NotFound, "no such parent record".into()));
            }
        }
        let seq = self.next_chunk(tenant, space, series).await?;
        let id = RecordId::new_v7(self.clock.now_ms());
        let chunk = SeriesChunk { parent: series.parent, seq, points: points.encode() };
        let op = Op::Append { coll: series.coll, rec: id, items: Vec::new(), series: Some(chunk) };
        let pushed = self.write_as_server(tenant, space, vec![op]).await?;
        let change = pushed.accepted.first().map_or(pushed.head, |(s, _)| *s);
        Ok(SeriesAppended { seq, id, change, pushed })
    }

    /// The parent record of `series` under the schema (`None` without one, or for a collection that isn't a series:
    /// the write's own checks refuse that).
    fn series_parent(&self, series: SeriesKey) -> Option<RecordKey> {
        let schema = self.schema.as_deref()?;
        let parent = schema.by_id(series.coll)?.parent.as_ref()?;
        Some(RecordKey { coll: schema.collection(&parent.collection)?.id, rec: series.parent })
    }

    /// The number the series' next chunk takes: one past the highest the index's last change holds (a device may
    /// write several chunks in one change; the index keeps the first), or 1 for a series with none. While the
    /// series' numbers don't repeat, that change holds the highest. Series spaces keep their whole log (they are
    /// never compacted), so the index has every chunk. It reads the index from the start, as a read does.
    async fn next_chunk(&self, tenant: TenantId, space: SpaceId, series: SeriesKey) -> Result<u64, CoreError> {
        let mut after = None;
        let mut last = None;
        loop {
            let page = self.store.series_chunks(tenant, space, series, after, INDEX_PAGE).await?;
            if let Some(r) = page.last() {
                after = Some((r.seq, r.change));
                last = Some(*r);
            }
            if page.len() < INDEX_PAGE as usize {
                break;
            }
        }
        let Some(row) = last else { return Ok(1) };
        let mut high = row.seq;
        if let Some(set) = self.indexed_change(tenant, space, &row).await? {
            let numbers = set.ops.iter().filter_map(|op| op.series_chunk()).filter(|(k, _)| *k == series);
            high = numbers.fold(high, |h, (_, c)| h.max(c.seq));
        }
        Ok(high.saturating_add(1))
    }

    /// The change an index row points at, decoded; `None` when it was pruned or dropped (the series was deleted)
    /// since the index was read.
    pub(crate) async fn indexed_change(
        &self,
        tenant: TenantId,
        space: SpaceId,
        row: &SeriesChunkRow,
    ) -> Result<Option<ChangeSet>, CoreError> {
        let got =
            match self.store.changes_after(tenant, space, Seq(row.change.0.saturating_sub(1)), Limit::rows(1)).await {
                Ok(page) => page.changes,
                Err(StoreError::Pruned { .. }) => return Ok(None),
                Err(e) => return Err(e.into()),
            };
        let Some(c) = got.into_iter().next().filter(|c| c.seq == row.change) else { return Ok(None) };
        crate::materialise::stored_change(&c.body).map(Some).ok_or(CoreError::Corrupt(c.seq))
    }
}
