//! The read API (design §8.1): one collection of a readable or server space, read from its materialised records a
//! page at a time and decoded by the schema, for anything that isn't a syncing device: the app's backend, support
//! tools, exports, AI and MCP tools.
//!
//! Two readers: an account (with its own token, or the app's backend acting on its behalf), which must be allowed
//! to read the space ([`Access::can_read`](crate::Access::can_read)) and sees only the records
//! [`Access::can_read_record`](crate::Access::can_read_record) lets through; and the app's backend itself, which
//! reads every record. An account reads a collection with visibility (design §6.3.2) as its devices do: only the
//! records its role and the records' subjects let it see, without the fields it may not see. Private spaces are refused: their records are sealed, and only members' devices can open
//! them.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value as Json, json};
use teisync_foundation::SeriesKey;
use teisync_foundation::{AccountId, CollectionId, DeviceId, ErrorKind, RecordId, Seq, SpaceId, TenantId};
use teisync_merge::{ChangeSet, MAX_REDIRECT_HOPS, Record};
use teisync_schema::{Collection, Privacy, Schema};
use teisync_storage::{
    Limit, Member, MemberState, MonthsBehind, PAGE_BYTES, RecordKey, RecordRow, RecordSlot, SpaceAuthor, SpaceInfo,
    SpaceMode, SyncStore,
};

use crate::json::value_json;
use crate::series::SeriesRest;
use crate::{CoreError, Server};

/// The most records a page of the read API holds.
pub const MAX_READ_PAGE: u32 = 1000;
/// A page's size when the caller doesn't say.
pub const DEFAULT_READ_PAGE: u32 = 100;
/// Storage pages one read looks through to fill its page when records are left out (tombstones, or records
/// [`Access::can_read_record`](crate::Access::can_read_record) refuses). A page that comes back short with `next`
/// set has more after it.
const SCAN_PAGES: usize = 10;

/// How often one fetch by id reads its records at most, while changes come in between ([`Server::begin_fetch`]).
const FETCH_READS: usize = 4;

/// The most records one fetch by id names ([`Server::fetch_records`]).
pub const MAX_FETCH: usize = 100;

/// The bytes of records a read or a fetch by id stops at, past its first record: the caller asks for the rest.
const RECORD_PAGE_BYTES: u64 = PAGE_BYTES as u64;

/// The most month buckets one fetch of a private space's changes names ([`Server::fetch_months`]).
pub const MAX_FETCH_MONTHS: usize = 100;

/// The most changes one page of [`Server::fetch_months`] holds, and its size when the caller doesn't say.
pub const MAX_MONTH_PAGE: u32 = 500;

/// The most bytes of changes one page of [`Server::fetch_months`], or one step of [`Server::backfill_months`], holds
/// (one change at the least).
const MONTH_PAGE_BYTES: u32 = 4 << 20;

/// What a fetch of a private space's changes by month found ([`Server::fetch_months`]).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct FetchedMonths {
    /// The space's head before the changes were read: every change indexed under the months up to it is in this
    /// page or a later one.
    pub as_of: Seq,
    /// The sealed changes, in log order, with their seqs.
    pub changes: Vec<(Seq, teisync_client::Envelope)>,
    /// Whether more follow the last one.
    pub more: bool,
}

/// What one step of the months back-fill did ([`Server::backfill_months`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonthsStep {
    /// The changes read from the log.
    pub read: u64,
    /// The index rows added.
    pub added: u64,
    /// Where the space's next step starts; `None` when the log is read to its head, or another node moved the mark
    /// meanwhile (this step then wrote nothing, and that node goes on).
    pub next: Option<MonthsBehind>,
}

/// What a fetch by id found ([`Server::fetch_records`]).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct FetchedRecords {
    /// The space's head as the records were read: each holds every change up to it, and none after it unless the space
    /// is written to all the time ([`Server::fetch_records`] reads a few times then).
    pub as_of: Seq,
    /// The records the reader may see, each its whole merged state (Trash included), followed by the records the
    /// redirects of any of them lead to (design §4.3).
    pub records: Vec<Record>,
    /// The keys asked for that the server doesn't have, or won't show this reader.
    pub removed: Vec<(CollectionId, RecordId)>,
    /// For a record that owns series (a ride's track): the changes that hold its chunks, in log order.
    pub series: Vec<(Seq, ChangeSet)>,
    /// Whether some of the keys asked for are in neither list, as the answer was full: ask for those again.
    pub more: bool,
}

/// A record for a fetch ([`Server::fetch_record`]).
enum Fetched {
    /// The reader may not see it.
    Hidden,
    /// It holds more than the answer has room for.
    NoRoom,
    /// It, then the records its redirects lead to, and the changes holding their series.
    Whole { records: Vec<Record>, series: Vec<(Seq, ChangeSet)>, bytes: u64 },
}

/// Who reads records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reader {
    /// The app's backend, as itself: every record of the collection.
    Backend,
    /// An account, with its own token or through the app's backend acting on its behalf: it must be allowed to read
    /// the space, and sees only the records its access rules let through.
    Account(AccountId),
}

/// Which records to read.
#[derive(Clone, Copy, Debug)]
pub struct RecordsQuery<'a> {
    /// The collection, by its name in the server's schema or its id.
    pub collection: &'a str,
    /// Start after this record id (the previous page's `next`).
    pub after: Option<RecordId>,
    /// The most records to return (1 to [`MAX_READ_PAGE`]; out of range is clamped).
    pub limit: u32,
    /// Include deleted records (Trash), marked `deleted`.
    pub deleted: bool,
}

/// One record as read.
#[derive(Clone, Debug, PartialEq)]
pub struct ReadRecord {
    /// The seq of the commit that last wrote it.
    pub seq: Seq,
    /// The merged record.
    pub record: Record,
    /// The account that created it: the account its create stamp's device writes for (design §14.1, G1). `None`
    /// when the server wrote it, or the account was erased.
    pub created_by: Option<AccountId>,
    /// The account of its newest write, the same way.
    pub updated_by: Option<AccountId>,
}

/// A page of records.
#[derive(Clone, Debug, PartialEq)]
pub struct RecordsPage {
    /// The collection read.
    pub coll: CollectionId,
    /// The space's head when the page was read: a record may be newer (its `seq` says so).
    pub as_of: Seq,
    /// The records, in record id order.
    pub records: Vec<ReadRecord>,
    /// Where the next page starts (pass it as `after`), when there may be more.
    pub next: Option<RecordId>,
}

impl RecordsPage {
    /// The page as JSON: `{"collection", "as_of", "next", "records": [{"id", "seq", "deleted", "created_ms",
    /// "updated_ms", "created_by", "updated_by", "fields": {"<name>": value}}]}`. `created_by` and `updated_by` are
    /// account ids, `null` when unknown. Fields go by their schema names (live fields only), with
    /// values as the admin API writes them (ids as UUID text, bytes as arrays of numbers, a file as
    /// `{"blob": "<hex>"}`); an unset field is `null`.
    pub fn json(&self, schema: &Schema) -> Json {
        let coll = schema.by_id(self.coll);
        let records: Vec<Json> = self.records.iter().map(|r| record_json(coll, r)).collect();
        json!({
            "collection": coll.map_or_else(|| self.coll.0.to_string(), |c| c.name.clone()),
            "as_of": self.as_of.0,
            "next": self.next.map(|n| n.to_string()),
            "records": records,
        })
    }
}

/// One record as JSON (see [`RecordsPage::json`]).
pub(crate) fn record_json(coll: Option<&Collection>, r: &ReadRecord) -> Json {
    let rec = &r.record;
    let fields: Map<String, Json> = coll
        .map(|c| {
            c.live_fields()
                .into_iter()
                .map(|f| (f.name.clone(), rec.get(f.tag).map_or(Json::Null, |v| value_json(&v))))
                .collect()
        })
        .unwrap_or_default();
    json!({
        "id": rec.id.to_string(),
        "seq": r.seq.0,
        "deleted": rec.is_deleted(),
        "created_ms": rec.created.map(|s| s.hlc.ms()),
        "updated_ms": rec.updated.hlc.ms(),
        "created_by": r.created_by.map(|a| a.to_string()),
        "updated_by": r.updated_by.map(|a| a.to_string()),
        "fields": fields,
    })
}

pub(crate) fn refused(kind: ErrorKind, why: &str) -> CoreError {
    CoreError::Refused(kind, why.into())
}

/// The collection a read names, by name or id: one whose data the server keeps as records (not key-value entries
/// or series chunks, which live only in the log, not one that stays on devices, and not one the schema marks
/// private, whose values the server never hands out).
pub(crate) fn collection<'a>(schema: &'a Schema, name: &str) -> Result<&'a Collection, CoreError> {
    let coll = schema
        .collection(name)
        .or_else(|| name.parse::<u32>().ok().and_then(|id| schema.by_id(CollectionId(id))))
        .ok_or_else(|| refused(ErrorKind::NotFound, "no such collection"))?;
    if !coll.sync {
        return Err(refused(ErrorKind::Invalid, "this collection stays on devices (sync = false)"));
    }
    if coll.privacy == Privacy::Private {
        return Err(refused(
            ErrorKind::Unsupported,
            "this collection is private (privacy = \"private\"): the server doesn't serve its values",
        ));
    }
    if coll.log_only() {
        return Err(refused(
            ErrorKind::Invalid,
            "key-value and series collections live in the change log, not in records",
        ));
    }
    Ok(coll)
}

impl<S: SyncStore> Server<S> {
    /// A page of `space`'s records of one collection, for `reader` (see the module docs).
    ///
    /// Refusals: [`ErrorKind::NotFound`] for an unknown space or collection (or a server with no schema);
    /// [`ErrorKind::Forbidden`] when an account may not read the space, or the space syncs by rules (its streams
    /// decide what each account sees); [`ErrorKind::Unsupported`] for a private space (sealed) or a collection the
    /// schema marks `privacy = "private"`;
    /// [`ErrorKind::Invalid`] for a collection the server keeps no records of.
    pub async fn read_records(
        &self,
        tenant: TenantId,
        space: SpaceId,
        reader: Reader,
        query: RecordsQuery<'_>,
    ) -> Result<RecordsPage, CoreError> {
        let schema = self.schema.as_ref().ok_or_else(|| refused(ErrorKind::NotFound, "the server has no schema"))?;
        let coll = collection(schema, query.collection)?;
        let (info, member) = self.read_gate(tenant, space, reader).await?;
        let limit = query.limit.clamp(1, MAX_READ_PAGE);
        let mut records = Vec::new();
        let mut as_of = None;
        let mut after = query.after;
        let mut kept = 0;
        for _ in 0..SCAN_PAGES {
            let want = limit.saturating_sub(u32::try_from(records.len()).unwrap_or(u32::MAX)).max(1);
            let page = self.store.snapshot_page(tenant, space, coll.id, after, Limit::page(want)).await?;
            as_of.get_or_insert(page.as_of);
            // Short of its rows with more to come: the page was full by its bytes.
            let cut = page.next.is_some() && page.records.len() < want as usize;
            // A record redirected to another (design §4.3) is a duplicate: the one that stands for it is listed
            // instead, when there is one this reader sees.
            let mut targets: Vec<RecordKey> =
                page.records.iter().filter_map(|r| r.redirect_to.map(|rec| RecordKey { coll: coll.id, rec })).collect();
            targets.sort_unstable();
            targets.dedup();
            let mut standing: BTreeSet<RecordId> = BTreeSet::new();
            while !targets.is_empty() {
                let asked = std::mem::take(&mut targets);
                let slots = self.store.records_within(tenant, space, &asked, PAGE_BYTES).await?;
                for (key, slot) in asked.into_iter().zip(slots) {
                    let row = match slot {
                        RecordSlot::Read(row) => row,
                        RecordSlot::Missing => continue,
                        RecordSlot::Left => {
                            targets.push(key);
                            continue;
                        }
                    };
                    let mut record =
                        postcard::from_bytes::<Record>(&row.body).map_err(|_| CoreError::Corrupt(row.seq))?;
                    self.open_records(tenant, space, std::slice::from_mut(&mut record)).await?;
                    if self.shown(&info, coll, member.as_ref(), reader, record).is_some() {
                        standing.insert(key.rec);
                    }
                }
            }
            for row in page.records {
                if (row.deleted && !query.deleted) || row.redirect_to.is_some_and(|to| standing.contains(&to)) {
                    continue;
                }
                let mut record = crate::materialise::stored_record(&row.body).ok_or(CoreError::Corrupt(row.seq))?;
                self.open_records(tenant, space, std::slice::from_mut(&mut record)).await?;
                let Some(record) = self.shown(&info, coll, member.as_ref(), reader, record) else { continue };
                kept += row.body.len() as u64;
                records.push(ReadRecord { seq: row.seq, record, created_by: None, updated_by: None });
            }
            after = page.next;
            let full = records.len() >= limit as usize || kept >= RECORD_PAGE_BYTES || (cut && kept > 0);
            if after.is_none() || full {
                break;
            }
        }
        self.name_authors(tenant, space, records.iter_mut().collect()).await?;
        Ok(RecordsPage { coll: coll.id, as_of: as_of.unwrap_or(info.seq), records, next: after })
    }

    /// [`Server::begin_fetch`] with the rest of its first record's series read too, all in memory.
    pub async fn fetch_records(
        &self,
        tenant: TenantId,
        space: SpaceId,
        reader: Reader,
        keys: &[(CollectionId, RecordId)],
    ) -> Result<FetchedRecords, CoreError> {
        let (mut out, rest) = self.begin_fetch(tenant, space, reader, keys).await?;
        if let Some(mut rest) = rest {
            while let Some(changes) = self.rest_of_series(tenant, space, &mut rest).await? {
                out.series.extend(changes);
            }
        }
        Ok(out)
    }

    /// Records of `space` by id, each as its whole merge state, for a device taking back records it let go of for
    /// their age (design §6.3, load by recency): what [`Server::read_records`] would show `reader` of each, Trash
    /// included, cut to the fields a restricted collection lets it see; and for a record that owns series, the
    /// changes holding their chunks. The records a redirect leads to come too, asked for or not. Every record comes with
    /// its series or not at all: at 8 MiB the answer stops, with [`FetchedRecords::more`], and only its first record
    /// (with the ones it leads to) goes past that, however large the series are: then the answer holds none of them, and
    /// the [`SeriesRest`] all, to read and send a part at a time ([`Server::rest_of_series`]). At most [`MAX_FETCH`]
    /// keys ([`ErrorKind::TooLarge`] past it). A key of a
    /// collection the server keeps no readable records of comes back in `removed`, as an unknown or hidden record
    /// does. Refusals as [`Server::read_records`]'s gate.
    ///
    /// The device skips the log's changes up to `as_of` for these records and applies the later ones, so a change
    /// that came between the two reads is a reason to read again.
    pub async fn begin_fetch(
        &self,
        tenant: TenantId,
        space: SpaceId,
        reader: Reader,
        keys: &[(CollectionId, RecordId)],
    ) -> Result<(FetchedRecords, Option<SeriesRest>), CoreError> {
        for _ in 1..FETCH_READS {
            let (out, rest, newest) = self.fetch_once(tenant, space, reader, keys).await?;
            if newest <= out.as_of {
                return Ok((out, rest));
            }
        }
        let (out, rest, _) = self.fetch_once(tenant, space, reader, keys).await?;
        Ok((out, rest))
    }

    /// One read of [`Server::begin_fetch`], and the seq of the newest change in the records it read.
    async fn fetch_once(
        &self,
        tenant: TenantId,
        space: SpaceId,
        reader: Reader,
        keys: &[(CollectionId, RecordId)],
    ) -> Result<(FetchedRecords, Option<SeriesRest>, Seq), CoreError> {
        let schema = self.schema.as_ref().ok_or_else(|| refused(ErrorKind::NotFound, "the server has no schema"))?;
        if keys.len() > MAX_FETCH {
            return Err(refused(ErrorKind::TooLarge, "a fetch names at most 100 records"));
        }
        let (info, member) = self.read_gate(tenant, space, reader).await?;
        let mut out = FetchedRecords { as_of: info.seq, ..FetchedRecords::default() };
        let mut newest = Seq(0);
        let mut wanted = Vec::with_capacity(keys.len());
        let mut named = BTreeSet::new();
        for &(coll, rec) in keys.iter().filter(|k| named.insert(**k)) {
            match schema.by_id(coll).filter(|c| collection(schema, &c.name).is_ok()) {
                Some(c) => wanted.push((c, RecordKey { coll, rec })),
                None => out.removed.push((coll, rec)),
            }
        }
        let stored: Vec<RecordKey> = wanted.iter().map(|(_, k)| *k).collect();
        let slots = if stored.is_empty() {
            Vec::new()
        } else {
            self.store.records_within(tenant, space, &stored, PAGE_BYTES).await?
        };
        // The records answered, and the bytes of them and their series.
        let mut sent = BTreeSet::new();
        let mut bytes = 0;
        let mut full = false;
        let mut rest = None;
        let mut left = Vec::new();
        for ((coll, key), slot) in wanted.into_iter().zip(slots) {
            if sent.contains(&(key.coll, key.rec)) {
                continue;
            }
            let row = match slot {
                RecordSlot::Missing => {
                    out.removed.push((key.coll, key.rec));
                    continue;
                }
                RecordSlot::Read(row) if !full => row,
                RecordSlot::Read(_) | RecordSlot::Left => {
                    left.push((key.coll, key.rec));
                    continue;
                }
            };
            let room = RECORD_PAGE_BYTES.saturating_sub(bytes);
            let who = (&info, member.as_ref(), reader);
            let mut got = self.fetch_record(tenant, space, who, coll, &row, &sent, Some(room), &mut newest).await?;
            if matches!(got, Fetched::NoRoom) && out.records.is_empty() {
                // The first record goes whatever it holds, its series after the answer.
                got = self.fetch_record(tenant, space, who, coll, &row, &sent, None, &mut newest).await?;
                if let Fetched::Whole { records, .. } = &got {
                    rest = Some(SeriesRest::new(records.iter().flat_map(|r| self.series_of(coll, r.id)), out.as_of));
                    full = true;
                }
            }
            match got {
                Fetched::Hidden => out.removed.push((key.coll, key.rec)),
                Fetched::NoRoom => {
                    full = true;
                    left.push((key.coll, key.rec));
                }
                Fetched::Whole { records, series, bytes: taken } => {
                    sent.extend(records.iter().map(|r| (r.coll, r.id)));
                    out.records.extend(records);
                    out.series.extend(series);
                    bytes += taken;
                }
            }
        }
        out.more = left.iter().any(|k| !sent.contains(k));
        Ok((out, rest, newest))
    }

    /// The record of `row` for [`Server::fetch_records`], with the changes holding its series, and the same of the
    /// records its redirects lead to (design §4.3), so the device reads it as the one that stands for it: all of it, or
    /// [`Fetched::NoRoom`] when it holds more than `room` bytes. With no `room` given, whatever its size, the series
    /// left out. A device takes back each record an answer names, so
    /// none goes without its series. `sent` is what the answer has already: a redirect to one of them ends there. `newest`
    /// becomes the highest seq of the records read, if it is lower.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_record(
        &self,
        tenant: TenantId,
        space: SpaceId,
        (info, member, reader): (&SpaceInfo, Option<&Option<Member>>, Reader),
        coll: &Collection,
        row: &RecordRow,
        sent: &BTreeSet<(CollectionId, RecordId)>,
        room: Option<u64>,
        newest: &mut Seq,
    ) -> Result<Fetched, CoreError> {
        let (mut records, mut series, mut bytes) = (Vec::<Record>::new(), Vec::new(), 0);
        let mut next = Some(Cow::Borrowed(row));
        while let Some(row) = next.take() {
            *newest = row.seq.max(*newest);
            bytes += row.body.len() as u64;
            if room.is_some_and(|r| bytes > r) {
                return Ok(Fetched::NoRoom);
            }
            let mut record = crate::materialise::stored_record(&row.body).ok_or(CoreError::Corrupt(row.seq))?;
            self.open_records(tenant, space, std::slice::from_mut(&mut record)).await?;
            let Some(record) = self.shown(info, coll, member, reader, record) else { break };
            if let Some(room) = room
                && !self.fetch_series(tenant, space, coll, record.id, &mut series, (&mut bytes, room)).await?
            {
                return Ok(Fetched::NoRoom);
            }
            let to = record.redirect.filter(|to| {
                !sent.contains(&(coll.id, *to)) && *to != record.id && records.iter().all(|r| r.id != *to)
            });
            records.push(record);
            if let Some(rec) = to.filter(|_| records.len() <= MAX_REDIRECT_HOPS) {
                let led_to = self.store.records(tenant, space, &[RecordKey { coll: coll.id, rec }]).await?;
                next = led_to.into_iter().next().flatten().map(Cow::Owned);
            }
        }
        Ok(if records.is_empty() { Fetched::Hidden } else { Fetched::Whole { records, series, bytes } })
    }

    /// The series `parent`, a record of `coll`, may own.
    fn series_of(&self, coll: &Collection, parent: RecordId) -> impl Iterator<Item = SeriesKey> {
        let children = self.schema.iter().flat_map(|s| s.collections.values());
        children
            .filter(|s| s.parent.as_ref().is_some_and(|p| p.collection == coll.name))
            .map(move |c| SeriesKey { coll: c.id, parent })
    }

    /// Adds the changes holding the chunks of `parent`'s series to `out`, and their stored bytes to the count; `false`
    /// once that passes the room, before it reads the changes past it.
    async fn fetch_series(
        &self,
        tenant: TenantId,
        space: SpaceId,
        coll: &Collection,
        parent: RecordId,
        out: &mut Vec<(Seq, ChangeSet)>,
        (bytes, room): (&mut u64, u64),
    ) -> Result<bool, CoreError> {
        for series in self.series_of(coll, parent) {
            let mut after = None;
            loop {
                let page = self.store.series_chunks(tenant, space, series, after, crate::series::INDEX_PAGE).await?;
                *bytes += page.iter().map(|r| r.bytes).sum::<u64>();
                if *bytes > room {
                    return Ok(false);
                }
                for row in &page {
                    // Only the chunks of this series go: nothing else of the change is the reader's to see.
                    // (A schema with series keeps the log whole, so an indexed change is never pruned.)
                    if let Some(mut set) = self.indexed_change(tenant, space, row).await? {
                        set.ops.retain(|op| op.series_chunk().is_some_and(|(k, _)| k == series));
                        if !set.ops.is_empty() {
                            out.push((row.change, set));
                        }
                    }
                }
                match page.last() {
                    Some(r) if page.len() == crate::series::INDEX_PAGE as usize => after = Some((r.seq, r.change)),
                    _ => break,
                }
            }
        }
        Ok(true)
    }

    /// One page of a private space's sealed changes indexed under any of the blinded `months` (design §6.3, §7.2,
    /// load by recency): a member's device takes back an old record by replaying the changes of the month it was
    /// made in. After seq
    /// `after`, at most `limit` (0: [`MAX_MONTH_PAGE`]) and a few MiB. Only an account that may read the space
    /// ([`Access::can_read`](crate::Access::can_read)); refused for a space that isn't private (its records are
    /// fetched by id, [`Server::fetch_records`]) and for more than [`MAX_FETCH_MONTHS`] months.
    pub async fn fetch_months(
        &self,
        tenant: TenantId,
        space: SpaceId,
        account: AccountId,
        months: &[[u8; 16]],
        after: Seq,
        limit: u32,
    ) -> Result<FetchedMonths, CoreError> {
        if months.len() > MAX_FETCH_MONTHS {
            return Err(refused(ErrorKind::TooLarge, "a fetch names at most 100 month buckets"));
        }
        let info =
            self.store.space(tenant, space).await?.ok_or_else(|| refused(ErrorKind::NotFound, "no such space"))?;
        let member = self.store.membership(tenant, space, account).await?;
        if !self.access.can_read(&info, member.as_ref()) {
            return Err(refused(ErrorKind::Forbidden, "not a member of this space"));
        }
        if info.mode != SpaceMode::Private {
            return Err(refused(ErrorKind::Invalid, "only a private space's changes are fetched by month"));
        }
        let rows = if limit == 0 { MAX_MONTH_PAGE } else { limit.min(MAX_MONTH_PAGE) };
        let limit = teisync_storage::Limit { rows, bytes: MONTH_PAGE_BYTES };
        let page = self.store.month_changes(tenant, space, months, after, limit).await?;
        let mut changes = Vec::with_capacity(page.changes.len());
        for c in page.changes {
            changes.push((c.seq, crate::decode_body(info.mode, &c.body).ok_or(CoreError::Corrupt(c.seq))?));
        }
        Ok(FetchedMonths { as_of: page.head, changes, more: page.has_more })
    }

    /// One step of the months back-fill of a private space (design §6.3, load by recency): reads at most `rows` changes
    /// (and at most 4 MiB, one change at the least) after its mark ([`MonthsBehind::indexed`]), indexes the ones that carry a months index and have no index rows (a
    /// node without this build took them), and moves the mark past what it read, in one transaction with the rows. A
    /// step that is lost leaves the mark where it was, and the next one reads the same changes again.
    pub async fn backfill_months(
        &self,
        tenant: TenantId,
        behind: &MonthsBehind,
        rows: u32,
    ) -> Result<MonthsStep, CoreError> {
        let space = &behind.space;
        let after = behind.indexed.max(Seq(space.floor.0.saturating_sub(1)));
        let limit = teisync_storage::Limit { rows, bytes: MONTH_PAGE_BYTES };
        let page = self.store.changes_after(tenant, space.id, after, limit).await?;
        let read = page.changes.len() as u64;
        // An empty page read to the head: what was left after the mark has gone from the log (a deleted series).
        let through = page.changes.last().map_or(page.head, |c| c.seq);
        let rows: Vec<(Seq, [u8; 16])> = page
            .changes
            .iter()
            .filter_map(|c| Some((c.seq, crate::decode_body(space.mode, &c.body)?.months_index().ok()??)))
            .flat_map(|(seq, months)| months.into_iter().map(move |m| (seq, m)))
            .collect();
        let added = self.store.index_months(tenant, behind, through, &rows).await?;
        let next =
            (added.is_some() && through < page.head).then(|| MonthsBehind { space: space.clone(), indexed: through });
        Ok(MonthsStep { read, added: added.unwrap_or(0), next })
    }

    /// The checks every read of `space`'s records passes (see [`Server::read_records`]): its info, and for an account
    /// its membership (`Some`), which may read the space.
    pub(crate) async fn read_gate(
        &self,
        tenant: TenantId,
        space: SpaceId,
        reader: Reader,
    ) -> Result<(SpaceInfo, Option<Option<Member>>), CoreError> {
        let info =
            self.store.space(tenant, space).await?.ok_or_else(|| refused(ErrorKind::NotFound, "no such space"))?;
        // `Some(membership)` when an account reads: it is checked, and each record is asked about.
        let member = match reader {
            Reader::Backend => None,
            Reader::Account(account) => {
                let member = self.store.membership(tenant, space, account).await?;
                if !self.access.can_read(&info, member.as_ref()) {
                    return Err(refused(ErrorKind::Forbidden, "not a member of this space"));
                }
                Some(member)
            }
        };
        if info.mode == SpaceMode::Private {
            return Err(refused(
                ErrorKind::Unsupported,
                "a private space's records are sealed; only its members' devices can read them",
            ));
        }
        if member.is_some() && self.syncs_by_rules(&info) {
            return Err(refused(ErrorKind::Forbidden, "this space syncs by rules: subscribe to its streams"));
        }
        Ok((info, member))
    }

    /// `record` as `reader` may see it, or `None` when it may not: an account sees only the records its access rules
    /// let through, and a restricted collection's records and fields as its role and the record's subjects allow
    /// (design §6.3.2); without an active membership, none of them.
    pub(crate) fn shown(
        &self,
        info: &SpaceInfo,
        coll: &Collection,
        member: Option<&Option<Member>>,
        reader: Reader,
        record: Record,
    ) -> Option<Record> {
        if let Some(m) = member
            && !self.access.can_read_record(info, m.as_ref(), &record)
        {
            return None;
        }
        match (member, reader) {
            (Some(m), Reader::Account(account)) if coll.restricted() => {
                let m = m.as_ref().filter(|m| m.state == MemberState::Active)?;
                coll.view(teisync_schema::Reader { role: m.role, account }, record)
            }
            _ => Some(record),
        }
    }

    /// A page of the accounts the devices that wrote in `space` write for (design §14.1, G1), in device id order
    /// after `after`, at most `limit` (1 to [`MAX_READ_PAGE`]; out of range is clamped), for `account`: it must be
    /// allowed to read the space ([`ErrorKind::Forbidden`] otherwise). Devices name the authors of records with it.
    pub async fn read_authors(
        &self,
        tenant: TenantId,
        space: SpaceId,
        account: AccountId,
        after: Option<DeviceId>,
        limit: u32,
    ) -> Result<Vec<SpaceAuthor>, CoreError> {
        let info =
            self.store.space(tenant, space).await?.ok_or_else(|| refused(ErrorKind::NotFound, "no such space"))?;
        let member = self.store.membership(tenant, space, account).await?;
        if !self.access.can_read(&info, member.as_ref()) {
            return Err(refused(ErrorKind::Forbidden, "not a member of this space"));
        }
        Ok(self.store.space_authors(tenant, space, after, limit.clamp(1, MAX_READ_PAGE)).await?)
    }

    /// Fills in each record's `created_by` and `updated_by` from the accounts its stamps' devices write for.
    pub(crate) async fn name_authors(
        &self,
        tenant: TenantId,
        space: SpaceId,
        records: Vec<&mut ReadRecord>,
    ) -> Result<(), CoreError> {
        let devices: BTreeSet<DeviceId> =
            records.iter().flat_map(|r| r.record.created.iter().chain([&r.record.updated]).map(|s| s.device)).collect();
        let devices: Vec<DeviceId> = devices.into_iter().collect();
        let accounts: BTreeMap<DeviceId, AccountId> = self
            .store
            .space_authors_of(tenant, space, &devices)
            .await?
            .into_iter()
            .map(|a| (a.device, a.account))
            .collect();
        for r in records {
            r.created_by = r.record.created.and_then(|s| accounts.get(&s.device).copied());
            r.updated_by = accounts.get(&r.record.updated.device).copied();
        }
        Ok(())
    }
}
