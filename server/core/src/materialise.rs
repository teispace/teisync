//! Validation against the schema, and the materialised records of readable and server spaces.

use std::collections::BTreeMap;

use teisync_foundation::{ErrorKind, FieldTag, Points, Seq, Stamp, Value};
use teisync_merge::{ChangeSet, Counted, Op, Record};
use teisync_schema::{CollectionKind, Schema, Stream, search};
use teisync_storage::{BucketUpsert, RecordKey, RecordUpsert, SearchUpsert, SpaceWrite};

use crate::CoreError;

/// Every op names a collection the schema has, of the right kind, and fields it declares. Series ops (design §8b)
/// go to append collections with a parent, which take nothing else; a change that adds chunks adds chunks of one
/// series and nothing more, and their points must read back. A change that writes a kv collection keeping only its
/// latest entries writes one key of it and nothing else. A `Reset` writes a resettable field. An op this build doesn't
/// know is left to the caller.
pub(crate) fn validate(schema: &Schema, cs: &ChangeSet) -> Result<(), (ErrorKind, String)> {
    let invalid = |why: String| Err((ErrorKind::Invalid, why));
    let mut chunks = false;
    // An op newer than this build (design §14.1 G2/G3) names nothing this can check: a push holding one waits for
    // an upgraded server (`Server::judge`).
    for op in cs.ops.iter().filter(|op| !op.is_unknown()) {
        let coll = schema
            .by_id(op.collection())
            .ok_or_else(|| (ErrorKind::Invalid, format!("unknown collection {}", op.collection().0)))?;
        if !coll.sync {
            return invalid(format!("collection {} stays on devices (sync = false)", coll.name));
        }
        let mut written = op.tag().into_iter().chain(match op {
            Op::Create { fields, .. } => fields.iter().map(|(t, _)| *t).collect(),
            _ => Vec::new(),
        });
        if let Some(f) = written.find_map(|t| coll.field_by_tag(t).filter(|f| f.local)) {
            return invalid(format!("field {}.{} stays on devices (local = true)", coll.name, f.name));
        }
        let series = coll.kind == CollectionKind::Append && coll.parent.is_some();
        let fits = match op {
            Op::KvPut { .. } | Op::KvDel { .. } => coll.kind == CollectionKind::Kv,
            Op::Append { series: Some(_), .. } | Op::DeleteSeries { .. } => series,
            Op::Append { series: None, .. } => coll.kind == CollectionKind::Append && !series,
            Op::Redirect { .. } => coll.kind == CollectionKind::Table,
            _ => coll.kind != CollectionKind::Kv,
        };
        if !fits {
            return invalid(format!("this op doesn't fit collection {}", coll.name));
        }
        // Design §4.3: a redirect points to a smaller id, so chains always step down and never loop.
        if let Op::Redirect { rec, to, .. } = op
            && to >= rec
        {
            return invalid(format!(
                "a redirect in {} points to a smaller id ({to} is not smaller than {rec})",
                coll.name
            ));
        }
        if let Some((_, chunk)) = op.series_chunk() {
            chunks = true;
            if chunk.seq == 0 {
                return invalid(format!("a chunk of {} is numbered 0 (series count from 1)", coll.name));
            }
            if let Err(e) = Points::decode(&chunk.points) {
                return invalid(format!("a chunk of {}: {e}", coll.name));
            }
        }
        let mut tags: Vec<FieldTag> = op.tag().into_iter().collect();
        if let Op::Create { fields, .. } = op {
            tags.extend(fields.iter().map(|(t, _)| *t));
        }
        if let Some(t) = tags.into_iter().find(|t| coll.field_by_tag(*t).is_none()) {
            return invalid(format!("unknown field {} in {}", t.0, coll.name));
        }
        // A write at a generation goes to a resettable `max` or `min` field (design §4.2).
        if let Op::Reset { tag, .. } = op
            && let Some(f) = coll.field_by_tag(*tag).filter(|f| !f.resettable)
        {
            return invalid(format!("field {}.{} isn't resettable", coll.name, f.name));
        }
    }
    if chunks && cs.series_index().chunk.is_none() {
        return invalid("series chunks are written alone: one series per change, no other ops".into());
    }
    if let Some(c) = cs.ops.iter().filter_map(|op| schema.by_id(op.collection())).find(|c| c.latest())
        && cs.kv_key().is_none()
    {
        return invalid(format!("{} keeps only its latest entries: one key per change, no other ops", c.name));
    }
    Ok(())
}

/// The ops that change materialised records: series ops (chunks and series deletes) don't, since the server keeps
/// series as changes only (design §8b).
pub(crate) fn record_op(op: &Op) -> Option<RecordKey> {
    if op.series_chunk().is_some() {
        return None;
    }
    op.record().map(|rec| RecordKey { coll: op.collection(), rec })
}

/// What a commit writes besides its changes: the records it touched, their bucket moves and their search terms.
#[derive(Default)]
pub(crate) struct Folded {
    /// The touched records, merged.
    pub(crate) records: Vec<RecordUpsert>,
    /// How they move between buckets.
    pub(crate) buckets: Vec<BucketUpsert>,
    /// Their search terms, in collections the server indexes.
    pub(crate) search: Vec<SearchUpsert>,
}

/// Folds the accepted changes' record ops into the stored records, in log order, and works out how each touched
/// record moves between the buckets of `streams` (design §6.3): in every bucket it is in now (so devices get its
/// new state), and out of every bucket it was in before but isn't any more. Records of collections the server
/// searches get their terms (design §14.2 B6).
pub(crate) async fn fold<W: SpaceWrite + Send>(
    w: &mut W,
    schema: &Schema,
    accepted: &[(Seq, &ChangeSet)],
    streams: &[&Stream],
) -> Result<Folded, CoreError> {
    let keys: Vec<RecordKey> = accepted.iter().flat_map(|(_, c)| &c.ops).filter_map(record_op).collect();
    let stored = load(w, keys).await?;
    if stored.is_empty() {
        return Ok(Folded::default());
    }
    let mut before: BTreeMap<RecordKey, Record> = BTreeMap::new();
    let mut records: BTreeMap<RecordKey, Record> = BTreeMap::new();
    for (key, rec) in stored {
        let rec = match rec {
            Some(rec) => {
                if streams.iter().any(|s| s.collection == key.coll) {
                    before.insert(key, rec.clone());
                }
                rec
            }
            None => Record::new(key.coll, key.rec),
        };
        records.insert(key, rec);
    }
    for (seq, cs) in accepted {
        apply(schema, &mut records, cs, Some(*seq));
    }
    let mut buckets = Vec::new();
    for (key, rec) in &records {
        for stream in streams.iter().filter(|s| s.collection == key.coll) {
            buckets.extend(moves(stream, *key, before.get(key), rec));
        }
    }
    let search = records.iter().filter_map(|(key, rec)| search_row(schema, *key, rec)).collect();
    let upserts = records
        .into_iter()
        .map(|(key, rec)| {
            Ok(RecordUpsert {
                key,
                deleted: rec.is_deleted(),
                redirect_to: rec.redirect,
                body: postcard::to_allocvec(&rec).map_err(|_| CoreError::Encode)?,
            })
        })
        .collect::<Result<_, CoreError>>()?;
    Ok(Folded { records: upserts, buckets, search })
}

/// A record's search row (design §14.2 B6), when the server indexes its collection: the terms of its searchable
/// fields ([`Collection::server_fts`](teisync_schema::Collection::server_fts)), or none (the row goes) when it is
/// deleted, redirected to another record (design §4.3), or they hold no word.
pub(crate) fn search_row(schema: &Schema, key: RecordKey, rec: &Record) -> Option<SearchUpsert> {
    let fields = schema.by_id(key.coll)?.server_fts();
    if fields.is_empty() {
        return None;
    }
    let mut texts: Vec<String> = Vec::new();
    if !rec.is_deleted() && rec.redirect.is_none() {
        for f in fields {
            match rec.get(f.tag) {
                Some(Value::Text(t)) => texts.push(t),
                Some(Value::List(items)) => {
                    texts.extend(items.into_iter().filter_map(|v| if let Value::Text(t) = v { Some(t) } else { None }));
                }
                _ => {}
            }
        }
    }
    let terms = search::server_terms(texts.iter().map(String::as_str));
    Some(SearchUpsert { key, terms: (!terms.is_empty()).then_some(terms) })
}

/// A stored record, decoded. Field states an earlier build stored as unknown and this one knows read as what they
/// are (design §4.3), so folds, reads and snapshots see them as a server that knew them from the start would.
pub(crate) fn stored_record(body: &[u8]) -> Option<Record> {
    reread_record(body).map(|(rec, _)| rec)
}

/// [`stored_record`], and whether a state read again changed it (its encoding then differs from `body`).
pub(crate) fn reread_record(body: &[u8]) -> Option<(Record, bool)> {
    let mut rec = postcard::from_bytes::<Record>(body).ok()?;
    let changed = teisync_proto::reread_record(&mut rec);
    Some((rec, changed))
}

/// A stored plain change set, decoded; ops an earlier build stored as unknown and this one knows read as what they
/// are (design §4.3).
pub(crate) fn stored_change(body: &[u8]) -> Option<ChangeSet> {
    let mut cs = postcard::from_bytes::<ChangeSet>(body).ok()?;
    teisync_proto::reread_change(&mut cs);
    Some(cs)
}

/// The stored records under `keys` (any order, repeats allowed), decoded; `None` for a key with no record yet.
pub(crate) async fn load<W: SpaceWrite + Send>(
    w: &mut W,
    mut keys: Vec<RecordKey>,
) -> Result<BTreeMap<RecordKey, Option<Record>>, CoreError> {
    keys.sort_unstable();
    keys.dedup();
    if keys.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rows = w.read_records(&keys).await?;
    keys.into_iter()
        .zip(rows)
        .map(|(key, row)| {
            let rec =
                row.map(|r| crate::materialise::stored_record(&r.body).ok_or(CoreError::Corrupt(r.seq))).transpose()?;
            Ok((key, rec))
        })
        .collect()
}

/// Applies one change's record ops to the records in `records`, the way every device does; ops on records not in
/// it are left out. `seq`: where the commit puts the change in the log (`first_wins` fields read it); `None` to see
/// what it would do before it has one.
pub(crate) fn apply(schema: &Schema, records: &mut BTreeMap<RecordKey, Record>, cs: &ChangeSet, seq: Option<Seq>) {
    let stamp = Stamp::new(cs.hlc, cs.device_id);
    // A change counts once per counter field of a record, as the sum of its contributions.
    let mut counted: BTreeMap<RecordKey, Counted> = BTreeMap::new();
    for op in &cs.ops {
        let Some(key) = record_op(op) else { continue };
        let coll = schema.by_id(op.collection());
        let kind_of = |t: FieldTag| coll.and_then(|c| c.merge_kind(t));
        let policy = coll.map(|c| c.delete).unwrap_or_default();
        if let Some(r) = records.get_mut(&key) {
            // An op that can't apply is skipped the same way on every device.
            let _ = r.apply_op(op, stamp, cs.change_id, seq, &kind_of, policy, counted.entry(key).or_default());
        }
    }
}

/// A record's bucket rows for one stream after a write: present in each bucket it is in now, removed from each it
/// was in before and has left.
pub(crate) fn moves(stream: &Stream, key: RecordKey, old: Option<&Record>, new: &Record) -> Vec<BucketUpsert> {
    let now = stream.buckets_of(new);
    let sort = stream.sort_of(new);
    let rule = stream.id.0;
    let mut out: Vec<BucketUpsert> =
        now.iter().map(|&bucket| BucketUpsert { bucket, rule, key, present: true, sort }).collect();
    if let Some(old) = old {
        for bucket in stream.buckets_of(old) {
            if !now.contains(&bucket) {
                out.push(BucketUpsert { bucket, rule, key, present: false, sort: None });
            }
        }
    }
    out
}
