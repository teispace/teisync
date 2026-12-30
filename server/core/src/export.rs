//! A readable or server space as the `data.jsonl` of the export format (design §8b), the lines a device writes for
//! the same space, so a device imports a server's export the way it imports its own.
//!
//! The values come from what the server holds, through the same [`teisync_schema::json`] helpers a device uses:
//!
//! - table and append records from the materialised records, a page at a time; a record's fields are its live
//!   fields as a device reads them;
//! - kv entries folded from the log with the device's merge (last writer wins, expired entries left out), and for
//!   collections that keep only their latest entries from the change each key keeps, which a prune leaves below the
//!   floor;
//! - series chunks from the log, through [`Server::read_series`], one series at a time.
//!
//! Collections in id order; within one, records by id (a device writes them in creation order, which the format
//! doesn't promise), kv entries by key, series by parent and chunk. Collections marked `privacy = "private"` are left
//! out and named by [`ExportLines::withheld`]: the server never hands out their values. Private spaces are refused
//! (the server can't read them); the person exports those on a device. Secret fields (`class = "c4"`) are
//! left out, as on a device.
//!
//! Memory: a page of records, one series, and the space's kv entries (read from the log before any line is
//! written, so they are whole when their collection's turn comes).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::{Map, Value as Json, json};
use teisync_foundation::{
    AccountId, BlobRefBytes, CollectionId, DeviceId, ErrorKind, FieldTag, RecordId, Seq, SeriesKey, Stamp, TenantId,
    Value,
};
use teisync_merge::{ChangeSet, KvEntry, Op, Record};
use teisync_schema::json::{field_json, untyped_json};
use teisync_schema::{Collection, CollectionKind, Privacy, Schema};
use teisync_storage::{Limit, SpaceInfo, SpaceMode, SyncStore};

use crate::series::SeriesWalk;
use crate::{CoreError, Server};

/// Records or changes read per page.
const PAGE: u32 = 500;

/// Body bytes per page of the log.
const LOG_BYTES: u32 = 4 << 20;

/// What an export wrote.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub struct ExportCounts {
    /// Records of table collections (those in Trash too).
    pub records: u64,
    /// Chunks of append collections without a parent.
    pub items: u64,
    /// Kv entries.
    pub kv: u64,
    /// Series chunks.
    pub series: u64,
}

/// Where an export stands.
#[derive(Clone, Copy)]
enum Phase {
    /// Reading the changes latest kv keys keep, of the `n`th such collection after this key digest.
    Kept(usize, Option<[u8; 16]>),
    /// Reading the log for kv entries and series, after this position.
    Log(Seq),
    /// Writing the `n`th collection, after this record (or series parent).
    Coll(usize, Option<RecordId>),
    Done,
}

/// A space's export lines, made a page at a time by [`ExportLines::next`]. Made by [`Server::export_lines`].
pub struct ExportLines<'a, S> {
    server: &'a Server<S>,
    schema: Arc<Schema>,
    tenant: TenantId,
    space: SpaceInfo,
    /// The collections exported, in id order.
    colls: Vec<CollectionId>,
    /// The exported kv collections that keep only their latest entries, in id order.
    latest: Vec<CollectionId>,
    withheld: Vec<String>,
    phase: Phase,
    kv: BTreeMap<(CollectionId, Vec<u8>), Option<KvEntry>>,
    series: BTreeSet<SeriesKey>,
    /// The series being written, some chunks at a time.
    walk: Option<(SeriesKey, SeriesWalk)>,
    counts: ExportCounts,
}

impl<S> std::fmt::Debug for ExportLines<'_, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportLines")
            .field("space", &self.space.id)
            .field("counts", &self.counts)
            .finish_non_exhaustive()
    }
}

fn line(out: &mut Vec<u8>, v: &Json) {
    // Writing JSON to a Vec can't fail.
    let _ = serde_json::to_writer(&mut *out, v);
    out.push(b'\n');
}

impl<S: SyncStore> Server<S> {
    /// Starts exporting `space` as the export format's JSON lines (see [`ExportLines`]). A private space is
    /// [`ErrorKind::Forbidden`] (its records are sealed); without a schema, [`ErrorKind::Invalid`] (the server can't
    /// name the fields).
    pub fn export_lines(&self, tenant: TenantId, space: SpaceInfo) -> Result<ExportLines<'_, S>, CoreError> {
        if space.mode == SpaceMode::Private {
            return Err(CoreError::Refused(
                ErrorKind::Forbidden,
                "a private space is sealed; its members export it on a device".into(),
            ));
        }
        let schema = self.schema.clone().ok_or_else(|| {
            CoreError::Refused(ErrorKind::Invalid, "the server has no schema to name the space's fields".into())
        })?;
        let mut cs: Vec<&Collection> = schema.collections.values().filter(|c| c.sync).collect();
        cs.sort_by_key(|c| c.id);
        let (withheld, cs): (Vec<&Collection>, Vec<&Collection>) =
            cs.into_iter().partition(|c| c.privacy == Privacy::Private);
        let latest: Vec<CollectionId> = cs.iter().filter(|c| c.latest()).map(|c| c.id).collect();
        let phase = if !latest.is_empty() {
            Phase::Kept(0, None)
        } else if cs.iter().any(|c| c.log_only()) {
            Phase::Log(Seq(space.floor.0.saturating_sub(1)))
        } else {
            Phase::Coll(0, None)
        };
        Ok(ExportLines {
            server: self,
            withheld: withheld.iter().map(|c| c.name.clone()).collect(),
            colls: cs.iter().map(|c| c.id).collect(),
            latest,
            schema: schema.clone(),
            tenant,
            space,
            phase,
            kv: BTreeMap::new(),
            series: BTreeSet::new(),
            walk: None,
            counts: ExportCounts::default(),
        })
    }
}

impl<S: SyncStore> ExportLines<'_, S> {
    /// What was written so far (all of it once [`ExportLines::next`] has returned `None`).
    pub fn counts(&self) -> ExportCounts {
        self.counts
    }

    /// The collections left out (`privacy = "private"`), by name.
    pub fn withheld(&self) -> &[String] {
        &self.withheld
    }

    /// The space as read when the export started.
    pub fn space(&self) -> &SpaceInfo {
        &self.space
    }

    /// The next lines (possibly none, when a page held nothing to write), or `None` when the export is done. `file`
    /// writes each file reference, as on a device.
    pub async fn next(
        &mut self,
        file: &mut (dyn FnMut(&BlobRefBytes) -> Json + Send),
    ) -> Result<Option<Vec<u8>>, CoreError> {
        let mut out = Vec::new();
        match self.phase {
            Phase::Done => return Ok(None),
            Phase::Kept(i, after) => self.phase = self.read_kept(i, after).await?,
            Phase::Log(after) => self.phase = self.read_log(after).await?,
            Phase::Coll(i, after) => {
                let schema = self.schema.clone();
                let Some(c) = self.colls.get(i).and_then(|id| schema.by_id(*id)) else {
                    self.phase = Phase::Done;
                    return Ok(Some(out));
                };
                let next = match c.kind {
                    CollectionKind::Kv => {
                        self.kv_lines(c, &mut out, file);
                        None
                    }
                    CollectionKind::Append if c.parent.is_some() => {
                        let next = self.series_lines(c, after, &mut out).await?;
                        if self.walk.is_some() {
                            return Ok(Some(out));
                        }
                        next
                    }
                    _ => self.record_lines(c, after, &mut out, file).await?,
                };
                self.phase = match next {
                    Some(n) => Phase::Coll(i, Some(n)),
                    None => Phase::Coll(i + 1, None),
                };
            }
        }
        Ok(Some(out))
    }

    /// Folds one page of the changes the `i`th latest kv collection keeps into the kv entries (below the floor too:
    /// a prune leaves them; those above it come again from the log, which merges the same); returns where to go on.
    async fn read_kept(&mut self, i: usize, after: Option<[u8; 16]>) -> Result<Phase, CoreError> {
        let Some(&coll) = self.latest.get(i) else {
            return Ok(Phase::Log(Seq(self.space.floor.0.saturating_sub(1))));
        };
        let page = self
            .server
            .store
            .kv_page(self.tenant, self.space.id, coll, after, Limit { rows: PAGE, bytes: LOG_BYTES })
            .await?;
        for c in &page.changes {
            let cs: ChangeSet = crate::materialise::stored_change(&c.body).ok_or(CoreError::Corrupt(c.seq))?;
            self.fold(&cs);
        }
        Ok(match page.next {
            Some(key) => Phase::Kept(i, Some(key)),
            None => Phase::Kept(i + 1, None),
        })
    }

    /// Folds one page of the log into the kv entries and the series list; returns where to go on.
    async fn read_log(&mut self, after: Seq) -> Result<Phase, CoreError> {
        let (t, s, head) = (self.tenant, self.space.id, self.space.seq);
        let page = self.server.store.changes_after(t, s, after, Limit { rows: PAGE, bytes: LOG_BYTES }).await?;
        let mut last = after;
        for c in page.changes.iter().take_while(|c| c.seq <= head) {
            let cs: ChangeSet = crate::materialise::stored_change(&c.body).ok_or(CoreError::Corrupt(c.seq))?;
            self.fold(&cs);
            last = c.seq;
        }
        Ok(if page.has_more && last < head && last > after { Phase::Log(last) } else { Phase::Coll(0, None) })
    }

    /// One change's kv writes and series chunks, the way a device folds them.
    fn fold(&mut self, cs: &ChangeSet) {
        let stamp = Stamp::new(cs.hlc, cs.device_id);
        for op in &cs.ops {
            if !self.colls.contains(&op.collection()) {
                continue;
            }
            match op {
                Op::KvPut { coll, key, value, expires_at } => {
                    KvEntry::merge(
                        self.kv.entry((*coll, key.clone())).or_default(),
                        Some(value.clone()),
                        stamp,
                        *expires_at,
                    );
                }
                Op::KvDel { coll, key } => {
                    KvEntry::merge(self.kv.entry((*coll, key.clone())).or_default(), None, stamp, None);
                }
                Op::DeleteSeries { coll, parent } => {
                    self.series.remove(&SeriesKey { coll: *coll, parent: *parent });
                }
                op => {
                    if let Some((key, _)) = op.series_chunk() {
                        self.series.insert(key);
                    }
                }
            }
        }
    }

    /// Every live kv entry of `c`, by key.
    fn kv_lines(&mut self, c: &Collection, out: &mut Vec<u8>, file: &mut (dyn FnMut(&BlobRefBytes) -> Json + Send)) {
        let now = self.server.clock.now_ms();
        let from = (c.id, Vec::new());
        for ((coll, key), entry) in self.kv.range(from..) {
            if *coll != c.id {
                break;
            }
            let Some(value) = entry.as_ref().and_then(|e| e.read_within(now, c.kv_ttl_ms())) else { continue };
            let mut v = json!({ "type": "kv", "collection": c.name, "value": untyped_json(value, &mut *file) });
            match std::str::from_utf8(key) {
                Ok(k) => v["key"] = k.into(),
                Err(_) => v["key_bytes"] = key.clone().into(),
            }
            line(out, &v);
            self.counts.kv += 1;
        }
    }

    /// The next chunks of the series being written, else of the next series of `c` after the parent `after`. Returns
    /// the series' parent once it is done, `None` when the collection is.
    async fn series_lines(
        &mut self,
        c: &Collection,
        after: Option<RecordId>,
        out: &mut Vec<u8>,
    ) -> Result<Option<RecordId>, CoreError> {
        let next = match after {
            _ if self.walk.is_some() => None,
            Some(p) => self.series.range(SeriesKey { coll: c.id, parent: p }..).find(|k| k.parent != p),
            None => self.series.range(SeriesKey { coll: c.id, parent: RecordId::from_bytes([0; 16]) }..).next(),
        };
        let (key, mut walk) = match (self.walk.take(), next.filter(|k| k.coll == c.id)) {
            (Some(on), _) => on,
            (None, Some(&key)) => (key, SeriesWalk::new(key)),
            (None, None) => return Ok(None),
        };
        let parts = self.server.walk_series(self.tenant, self.space.id, &mut walk, &|_| true, usize::MAX).await?;
        let Some(parts) = parts else { return Ok(Some(key.parent)) };
        self.walk = Some((key, walk));
        for part in &parts {
            let rows: Vec<&[i64]> = part.points.rows().collect();
            line(
                out,
                &json!({
                    "type": "series", "collection": c.name, "parent": key.parent.to_string(),
                    "seq": part.seq, "points": rows,
                }),
            );
            self.counts.series += 1;
        }
        Ok(Some(key.parent))
    }

    /// One page of `c`'s records after `after` (tombstones too); returns where the next page starts.
    async fn record_lines(
        &mut self,
        c: &Collection,
        after: Option<RecordId>,
        out: &mut Vec<u8>,
        file: &mut (dyn FnMut(&BlobRefBytes) -> Json + Send),
    ) -> Result<Option<RecordId>, CoreError> {
        let page = self.server.store.snapshot_page(self.tenant, self.space.id, c.id, after, Limit::page(PAGE)).await?;
        let fields: Vec<_> = c.live_fields().into_iter().filter(|f| f.may_export()).collect();
        let mut recs = Vec::with_capacity(page.records.len());
        for row in &page.records {
            let mut rec: Record = crate::materialise::stored_record(&row.body).ok_or(CoreError::Corrupt(row.seq))?;
            self.server.open_records(self.tenant, self.space.id, std::slice::from_mut(&mut rec)).await?;
            recs.push(rec);
        }
        let devices: BTreeSet<DeviceId> =
            recs.iter().flat_map(|r| r.created.iter().chain([&r.updated]).map(|s| s.device)).collect();
        let devices: Vec<DeviceId> = devices.into_iter().collect();
        let authors: BTreeMap<DeviceId, AccountId> = self
            .server
            .store
            .space_authors_of(self.tenant, self.space.id, &devices)
            .await?
            .into_iter()
            .map(|a| (a.device, a.account))
            .collect();
        for rec in recs {
            if c.kind == CollectionKind::Append {
                let items = match rec.get(FieldTag(0)) {
                    Some(Value::List(items)) => items,
                    _ => Vec::new(),
                };
                let items: Vec<Json> = items.iter().map(|v| untyped_json(v, &mut *file)).collect();
                line(out, &json!({ "type": "items", "collection": c.name, "id": rec.id.to_string(), "items": items }));
                self.counts.items += 1;
                continue;
            }
            let values: Map<String, Json> = fields
                .iter()
                .filter_map(|f| rec.get(f.tag).map(|v| (f.name.clone(), field_json(&f.ty, &v, &mut *file))))
                .collect();
            let mut l = json!({
                "type": "record", "collection": c.name, "id": rec.id.to_string(),
                "deleted": rec.is_deleted(), "fields": values,
            });
            // The accounts that created and last wrote it, when known (design §14.1, G1), and the record that stands
            // for it (design §4.3), as a device writes them.
            if let Some(o) = l.as_object_mut() {
                if let Some(to) = rec.redirect {
                    o.insert("redirect_to".into(), to.to_string().into());
                }
                if let Some(a) = rec.created.and_then(|s| authors.get(&s.device)) {
                    o.insert("created_by".into(), a.to_string().into());
                }
                if let Some(a) = authors.get(&rec.updated.device) {
                    o.insert("updated_by".into(), a.to_string().into());
                }
            }
            line(out, &l);
            self.counts.records += 1;
        }
        Ok(page.next)
    }
}
