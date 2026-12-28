//! Series on the server (design §9b): reading the chunks its index points at, decoded from the log, and
//! appending a chunk as the server (an app's backend seeding a track).
//!
//! The server keeps no unpacked points: `series_chunks` lists the changes that hold a series' chunks, and each
//! change's stored body holds the packed points. Only readable and server spaces can be read this way; a private
//! space's chunks are sealed.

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

impl<S: SyncStore> Server<S> {
    /// Reads a series of a readable or server space from the log: the chunks the series index lists, decoded,
    /// with their points in `range`. It reads every change the index holds for the series (one per chunk write),
    /// so it costs about what a device's first download of the series does. A private space's chunks are sealed:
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
        let mut chunks = Vec::new();
        let mut after = None;
        loop {
            let page = self.store.series_chunks(tenant, space, series, after, INDEX_PAGE).await?;
            for row in &page {
                let Some(set) = self.indexed_change(tenant, space, row).await? else { continue };
                for op in &set.ops {
                    let Some((key, chunk)) = op.series_chunk() else { continue };
                    let (true, Some(id)) = (key == series, op.record()) else { continue };
                    // A chunk that doesn't unpack is skipped, as every device skips it.
                    let Ok(points) = Points::decode(&chunk.points) else { continue };
                    if points.keys().any(keep) {
                        chunks.push(SeriesPart { seq: chunk.seq, id, change: row.change, points });
                    }
                }
            }
            match page.last() {
                Some(r) if page.len() == INDEX_PAGE as usize => after = Some((r.seq, r.change)),
                _ => break,
            }
        }
        chunks.sort_by_key(|p| (p.seq, p.id));
        let mut out = SeriesRead::default();
        let mut room = if range.limit == 0 { usize::MAX } else { range.limit };
        for mut part in chunks {
            let wanted = part.points.keys().filter(|&k| keep(k)).count();
            if room == 0 {
                out.more = true;
                break;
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
                break;
            }
        }
        Ok(out)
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
