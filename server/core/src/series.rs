//! Reading a series on the server (design §9b): the chunks its index points at, decoded from the log.
//!
//! The server keeps no unpacked points: `series_chunks` lists the changes that hold a series' chunks, and each
//! change's stored body holds the packed points. Only readable and server spaces can be read this way; a private
//! space's chunks are sealed.

use teisync_foundation::{ErrorKind, Points, RecordId, Seq, SeriesKey, SpaceId, TenantId};
use teisync_storage::{Limit, SpaceMode, StoreError, SyncStore};

use crate::{CoreError, Server};

/// Index rows read per page.
const INDEX_PAGE: u32 = 500;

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
                let got = match self.store.changes_after(tenant, space, Seq(row.change.0 - 1), Limit::rows(1)).await {
                    Ok(page) => page.changes,
                    // Pruned since the index was read.
                    Err(StoreError::Pruned { .. }) => continue,
                    Err(e) => return Err(e.into()),
                };
                // Dropped (the series was deleted) since the index was read: nothing to show.
                let Some(c) = got.into_iter().next().filter(|c| c.seq == row.change) else { continue };
                let set: teisync_merge::ChangeSet =
                    postcard::from_bytes(&c.body).map_err(|_| CoreError::Corrupt(c.seq))?;
                for op in &set.ops {
                    let Some((key, chunk)) = op.series_chunk() else { continue };
                    let (true, Some(id)) = (key == series, op.record()) else { continue };
                    // A chunk that doesn't unpack is skipped, as every device skips it.
                    let Ok(points) = Points::decode(&chunk.points) else { continue };
                    if points.keys().any(keep) {
                        chunks.push(SeriesPart { seq: chunk.seq, id, change: c.seq, points });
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
}
