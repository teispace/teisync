//! Server search (design §14.2 B6): full-text search of a collection's `fts` fields in readable and server spaces,
//! through the read API, with the same readers and checks as [`Server::read_records`].
//!
//! The server keeps search terms of each record in the storage backend's own full-text index (Postgres `tsvector`
//! with GIN, MySQL InnoDB FULLTEXT, SQLite FTS5), written with every commit: plain ASCII words that
//! `teisync_schema::search::server_terms` makes of the fields, each word as written and its key, so a search in
//! Nepali or Hindi finds the Devanagari and the romanised form as devices do. It indexes only what every reader of a
//! record may see and what the server may keep in clear ([`Collection::server_fts`]): never a private space (sealed;
//! its devices search on their own), a `privacy = "private"` collection, a `server_encrypt` field, a field of class
//! `c3` or `c4`, a field with its own visibility, or a `local` field (which never reaches the server).
//!
//! A collection whose searchable fields change gets its index built again from the stored records at startup
//! ([`Server::build_search`]); one that loses them has its rows dropped.

use std::collections::BTreeMap;

use serde_json::{Value as Json, json};
use teisync_foundation::{CollectionId, ErrorKind, RecordId, Seq, SpaceId, TenantId};
use teisync_schema::{Collection, Schema, search};
use teisync_storage::{PAGE_BYTES, RecordKey, RecordSlot, SearchTerm, SearchUpsert, StoreError, SyncStore};

use crate::materialise::search_row;
use crate::read::{collection, record_json, refused};
use crate::{CoreError, MAX_READ_PAGE, ReadRecord, Reader, Server};

/// Hits a search returns when the caller doesn't say how many.
pub const DEFAULT_SEARCH_LIMIT: u32 = 20;

/// Records a build reads per page.
const BUILD_PAGE: u32 = 500;

/// The matches a search ranks: the first ones in record id order, when a collection has more.
const CANDIDATES: u32 = MAX_READ_PAGE;

/// What to search.
#[derive(Clone, Copy, Debug)]
pub struct SearchQuery<'a> {
    /// The collection, by its name in the server's schema or its id.
    pub collection: &'a str,
    /// What the person typed: records holding every word match, the last one as a prefix unless the text ends
    /// with a space or punctuation.
    pub text: &'a str,
    /// The most hits (1 to [`MAX_READ_PAGE`]; out of range is clamped). Fewer come when those hold 8 MiB.
    pub limit: u32,
}

/// How `hit` ranks against one of a score and record: before it when it matches better, or as well with a smaller id.
fn ranks(hit: &SearchHit, (score, id): (f64, RecordId)) -> std::cmp::Ordering {
    score.total_cmp(&hit.score).then(hit.record.record.id.cmp(&id))
}

/// One record a search found.
#[derive(Clone, Debug, PartialEq)]
pub struct SearchHit {
    /// How well it matches (higher is better; comparable within one search): from the record's own terms, never
    /// from other records ([`teisync_schema::search::server_score`]).
    pub score: f64,
    /// The record, as the read API shows it.
    pub record: ReadRecord,
}

/// What a search found, best first.
#[derive(Clone, Debug, PartialEq)]
pub struct SearchPage {
    /// The collection searched.
    pub coll: CollectionId,
    /// The space's head when it was searched.
    pub as_of: Seq,
    /// The hits, best first.
    pub hits: Vec<SearchHit>,
}

impl SearchPage {
    /// The page as JSON: `{"collection", "as_of", "hits": [{"score", "record": {…}}]}`, each record as
    /// [`RecordsPage::json`](crate::RecordsPage::json) writes it.
    pub fn json(&self, schema: &Schema) -> Json {
        let coll = schema.by_id(self.coll);
        let hits: Vec<Json> =
            self.hits.iter().map(|h| json!({ "score": h.score, "record": record_json(coll, &h.record) })).collect();
        json!({
            "collection": coll.map_or_else(|| self.coll.0.to_string(), |c| c.name.clone()),
            "as_of": self.as_of.0,
            "hits": hits,
        })
    }
}

/// What [`Server::build_search`] did.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SearchBuilt {
    /// Collections whose index was built.
    pub collections: u64,
    /// Records indexed or taken out.
    pub rows: u64,
    /// Stored records that didn't decode, left out.
    pub skipped: u64,
    /// Rows dropped with collections no longer searched.
    pub dropped: u64,
}

impl<S: SyncStore> Server<S> {
    /// Searches `space`'s records of one collection for `query.text`, for `reader` (see the module docs and
    /// [`Server::read_records`]): records holding every word as written or by its key, best first. An account sees
    /// only the records it may read, as it reads them. The first 1000 matches in record id order are ranked, each by
    /// its own terms: a ranking that read other records' statistics would tell one tenant about another's words.
    ///
    /// The hits stop where their records pass 8 MiB (the best always comes), so there may be fewer than `limit` though
    /// more match.
    ///
    /// Refusals as [`Server::read_records`], and [`ErrorKind::Invalid`] for a collection the server searches
    /// nothing of (no `fts`, or only fields it doesn't index).
    pub async fn search_records(
        &self,
        tenant: TenantId,
        space: SpaceId,
        reader: Reader,
        query: SearchQuery<'_>,
    ) -> Result<SearchPage, CoreError> {
        let schema = self.schema.as_ref().ok_or_else(|| refused(ErrorKind::NotFound, "the server has no schema"))?;
        let coll = collection(schema, query.collection)?;
        if search::server_spec(coll).is_none() {
            return Err(refused(
                ErrorKind::Invalid,
                "the server searches no field of this collection (its fts fields, of those it may index)",
            ));
        }
        let (info, member) = self.read_gate(tenant, space, reader).await?;
        let limit = query.limit.clamp(1, MAX_READ_PAGE);
        let words = search::server_query(query.text);
        let terms: Vec<SearchTerm> =
            words.iter().map(|t| SearchTerm { any: t.any.clone(), prefix: t.prefix }).collect();
        let mut page = SearchPage { coll: coll.id, as_of: info.seq, hits: Vec::new() };
        if terms.is_empty() {
            return Ok(page);
        }
        // The backend matches; ranking is ours, from each record alone (a backend's reads statistics of every
        // tenant's rows). So it ranks the first [`CANDIDATES`] matches by id.
        let matches = self.store.search(tenant, space, coll.id, &terms, CANDIDATES).await?;
        let keys: Vec<RecordKey> = matches.iter().map(|rec| RecordKey { coll: coll.id, rec: *rec }).collect();
        // Each with its record's stored bytes; and the best one left out for them.
        let mut hits: Vec<(SearchHit, usize)> = Vec::new();
        let mut cut: Option<(f64, RecordId)> = None;
        // A few MiB of matches at a time, keeping the best of them.
        let mut left = keys;
        while !left.is_empty() {
            let asked = std::mem::take(&mut left);
            let slots = self.store.records_within(tenant, space, &asked, PAGE_BYTES).await?;
            for (key, slot) in asked.into_iter().zip(slots) {
                let row = match slot {
                    RecordSlot::Read(row) if !row.deleted => row,
                    // Deleted since it was indexed, or gone: not a hit.
                    RecordSlot::Read(_) | RecordSlot::Missing => continue,
                    RecordSlot::Left => {
                        left.push(key);
                        continue;
                    }
                };
                let mut record = crate::materialise::stored_record(&row.body).ok_or(CoreError::Corrupt(row.seq))?;
                let terms = search_row(schema, key, &record).and_then(|r| r.terms).unwrap_or_default();
                let score = search::server_score(&terms, &words);
                self.open_records(tenant, space, std::slice::from_mut(&mut record)).await?;
                let Some(record) = self.shown(&info, coll, member.as_ref(), reader, record) else { continue };
                let record = ReadRecord { seq: row.seq, record, created_by: None, updated_by: None };
                hits.push((SearchHit { score, record }, row.body.len()));
            }
            // Best first; the same score by record id, so the order is stable. A hit past the bytes an answer holds ends
            // the list: what ranks after it is out for good, even one that would fit.
            hits.retain(|(h, _)| cut.is_none_or(|c| ranks(h, c).is_lt()));
            hits.sort_by(|(a, _), (b, _)| ranks(a, (b.score, b.record.record.id)));
            hits.truncate(limit as usize);
            let mut bytes = 0;
            let over = hits.iter().position(|(_, size)| {
                bytes += size;
                bytes > PAGE_BYTES as usize
            });
            if let Some(at) = over.map(|at| at.max(1)).filter(|at| *at < hits.len()) {
                cut = Some((hits[at].0.score, hits[at].0.record.record.id));
                hits.truncate(at);
            }
        }
        page.hits = hits.into_iter().map(|(h, _)| h).collect();
        self.name_authors(tenant, space, page.hits.iter_mut().map(|h| &mut h.record).collect()).await?;
        Ok(page)
    }

    /// Builds the search index of every collection whose searchable fields changed since it was last built (or that
    /// has none yet) from the records already stored, then marks it built; drops the rows of collections the server
    /// searches no more. Commits index from the moment a node runs the schema; a row this build writes never
    /// replaces a newer one. Run it at startup, once every node runs the new schema (a node on the old one doesn't
    /// index the collection's writes). A stored record that doesn't decode is left out and counted.
    pub async fn build_search(&self) -> Result<SearchBuilt, CoreError> {
        let mut out = SearchBuilt::default();
        let Some(schema) = self.schema.clone() else { return Ok(out) };
        let built: BTreeMap<CollectionId, [u8; 16]> = self.store.search_built().await?.into_iter().collect();
        for coll in built.keys().filter(|c| schema.by_id(**c).and_then(search::server_spec).is_none()) {
            out.dropped += self.store.search_forget(*coll).await?;
        }
        for c in schema.collections.values() {
            let Some(spec) = search::server_spec(c) else { continue };
            if built.get(&c.id) == Some(&spec) {
                continue;
            }
            self.index_collection(&schema, c, &mut out).await?;
            let now = i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX);
            self.store.search_mark(c.id, spec, now).await?;
            out.collections += 1;
        }
        Ok(out)
    }

    /// Indexes every stored record of `c`, in every tenant and space, at its seq.
    async fn index_collection(&self, schema: &Schema, c: &Collection, out: &mut SearchBuilt) -> Result<(), CoreError> {
        let mut after: Option<(TenantId, SpaceId, RecordId)> = None;
        loop {
            let page = self.store.records_scan(c.id, after, BUILD_PAGE).await?;
            // A page of large records may be short of its rows: only an empty one is the end.
            if page.is_empty() {
                return Ok(());
            }
            after = page.last().map(|r| (r.tenant, r.space, r.row.key.rec));
            let mut rows: BTreeMap<(TenantId, SpaceId), Vec<(SearchUpsert, Seq)>> = BTreeMap::new();
            for r in page {
                let Some(rec) = crate::materialise::stored_record(&r.row.body) else {
                    out.skipped += 1;
                    continue;
                };
                if let Some(row) = search_row(schema, r.row.key, &rec) {
                    rows.entry((r.tenant, r.space)).or_default().push((row, r.row.seq));
                }
            }
            for ((t, s), rows) in rows {
                match self.store.search_index(t, s, &rows).await {
                    // Deleted meanwhile: nothing to index.
                    Ok(()) | Err(StoreError::SpaceNotFound) => out.rows += rows.len() as u64,
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
}
