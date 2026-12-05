//! Validation against the schema, and the materialised records of readable and server spaces.

use std::collections::BTreeMap;

use teisync_foundation::{ErrorKind, FieldTag, Stamp};
use teisync_merge::{ChangeSet, Op, Record};
use teisync_schema::{CollectionKind, Schema};
use teisync_storage::{RecordKey, RecordUpsert, SpaceWrite};

use crate::CoreError;

/// The field an op touches, if it names one.
fn tag(op: &Op) -> Option<FieldTag> {
    match op {
        Op::Set { tag, .. }
        | Op::Resolve { tag, .. }
        | Op::Add { tag, .. }
        | Op::SetAdd { tag, .. }
        | Op::SetRemove { tag, .. }
        | Op::Put { tag, .. }
        | Op::Del { tag, .. }
        | Op::Text { tag, .. } => Some(*tag),
        _ => None,
    }
}

/// Every op names a collection the schema has, of the right kind, and fields it declares.
pub(crate) fn validate(schema: &Schema, cs: &ChangeSet) -> Result<(), (ErrorKind, String)> {
    for op in &cs.ops {
        let coll = schema
            .by_id(op.collection())
            .ok_or_else(|| (ErrorKind::Invalid, format!("unknown collection {}", op.collection().0)))?;
        let fits = match op {
            Op::KvPut { .. } | Op::KvDel { .. } => coll.kind == CollectionKind::Kv,
            Op::Append { .. } => coll.kind == CollectionKind::Append,
            _ => coll.kind != CollectionKind::Kv,
        };
        if !fits {
            return Err((ErrorKind::Invalid, format!("this op doesn't fit collection {}", coll.name)));
        }
        let mut tags: Vec<FieldTag> = tag(op).into_iter().collect();
        if let Op::Create { fields, .. } = op {
            tags.extend(fields.iter().map(|(t, _)| *t));
        }
        if let Some(t) = tags.into_iter().find(|t| coll.field_by_tag(*t).is_none()) {
            return Err((ErrorKind::Invalid, format!("unknown field {} in {}", t.0, coll.name)));
        }
    }
    Ok(())
}

/// Folds the accepted changes' record ops into the stored records, in log order.
pub(crate) async fn fold<W: SpaceWrite + Send>(
    w: &mut W,
    schema: &Schema,
    accepted: &[&ChangeSet],
) -> Result<Vec<RecordUpsert>, CoreError> {
    let mut keys: Vec<RecordKey> = accepted
        .iter()
        .flat_map(|c| &c.ops)
        .filter_map(|op| op.record().map(|rec| RecordKey { coll: op.collection(), rec }))
        .collect();
    keys.sort_unstable();
    keys.dedup();
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let rows = w.read_records(&keys).await?;
    let mut records: BTreeMap<RecordKey, Record> = BTreeMap::new();
    for (key, row) in keys.iter().zip(rows) {
        let rec = match row {
            Some(r) => postcard::from_bytes(&r.body).map_err(|_| CoreError::Corrupt(r.seq))?,
            None => Record::new(key.coll, key.rec),
        };
        records.insert(*key, rec);
    }
    for cs in accepted {
        let stamp = Stamp::new(cs.hlc, cs.device_id);
        for op in &cs.ops {
            let Some(rec) = op.record() else { continue };
            let coll = schema.by_id(op.collection());
            let kind_of = |t: FieldTag| coll.and_then(|c| c.merge_kind(t));
            let policy = coll.map(|c| c.delete).unwrap_or_default();
            if let Some(r) = records.get_mut(&RecordKey { coll: op.collection(), rec }) {
                // An op that can't apply is skipped the same way on every device.
                let _ = r.apply(op, stamp, cs.change_id, &kind_of, policy);
            }
        }
    }
    records
        .into_iter()
        .map(|(key, rec)| {
            Ok(RecordUpsert {
                key,
                deleted: rec.is_deleted(),
                body: postcard::to_allocvec(&rec).map_err(|_| CoreError::Encode)?,
            })
        })
        .collect()
}
