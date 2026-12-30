//! Strict references (design §4.2): in a readable or server space, a change that points a `strict` ref field at no
//! live record of its target collection is refused for good with `invalid` and a message starting `missing_ref`. A
//! record created earlier in the same push, or by the change itself, counts; one in Trash doesn't. Clearing the field
//! (null) always goes through, and so does deleting a record strict refs point at: those references dangle, as any
//! `ref` may. A ref to a record redirected to another (design §4.3) counts when the record its redirects lead to is
//! live. Private spaces aren't read by the server, so there the field merges and checks like any `ref`.

use std::collections::{BTreeMap, HashSet};

use teisync_foundation::{RecordId, Value};
use teisync_merge::{ChangeSet, MAX_REDIRECT_HOPS, Op, Record};
use teisync_schema::{FieldType, Schema};
use teisync_storage::{RecordKey, SpaceWrite};

use crate::CoreError;
use crate::materialise::{apply, record_op};
use crate::stored::Stored;

/// One push's view of the records its strict refs point at, as the changes admitted so far leave them.
pub(crate) struct StrictRefs<'s> {
    schema: &'s Schema,
    /// The targets' outlines; `None` while there is none.
    records: BTreeMap<RecordKey, Option<Record>>,
}

/// The records `cs` points strict refs at, and the target records it writes, as it leaves them.
pub(crate) struct Admitted(BTreeMap<RecordKey, Record>);

impl<'s> StrictRefs<'s> {
    /// Looks up the records `changes` point strict refs at: `None` when they point none. A record the changes write
    /// too is read, since what they do to it counts; of the others the body stays in the database.
    pub(crate) async fn load<'c, W: SpaceWrite + Send>(
        w: &mut W,
        stored: &mut Stored,
        schema: &'s Schema,
        changes: impl IntoIterator<Item = &'c ChangeSet>,
    ) -> Result<Option<Self>, CoreError> {
        let changes: Vec<&ChangeSet> = changes.into_iter().collect();
        let keys: Vec<RecordKey> = changes.iter().flat_map(|cs| target_keys(schema, cs)).collect();
        if keys.is_empty() {
            return Ok(None);
        }
        let written: HashSet<RecordKey> = changes.iter().flat_map(|cs| &cs.ops).filter_map(record_op).collect();
        let mut records = Self::look_up(w, stored, &written, keys).await?;
        // The records the targets' redirects lead to, a hop at a time.
        for _ in 0..MAX_REDIRECT_HOPS {
            let next: Vec<RecordKey> = records
                .iter()
                .filter_map(|(k, r)| Some(RecordKey { coll: k.coll, rec: r.as_ref()?.redirect? }))
                .filter(|k| !records.contains_key(k))
                .collect();
            if next.is_empty() {
                break;
            }
            records.extend(Self::look_up(w, stored, &written, next).await?);
        }
        Ok(Some(Self { schema, records }))
    }

    async fn look_up<W: SpaceWrite + Send>(
        w: &mut W,
        stored: &mut Stored,
        written: &HashSet<RecordKey>,
        keys: Vec<RecordKey>,
    ) -> Result<BTreeMap<RecordKey, Option<Record>>, CoreError> {
        let (read, stand) = keys.into_iter().partition(|k| written.contains(k));
        let mut records = stored.outlines(w, read).await?;
        records.extend(stored.standing(w, stand).await?);
        Ok(records)
    }

    /// Whether every strict ref `cs` writes points at a live record once the changes admitted before it and `cs`
    /// itself are in. Nothing changes until [`StrictRefs::admit`]. `taken_before`: a change pushed again after a
    /// server restore that the server took before it (#445): its refs aren't checked (they may dangle, as after a
    /// delete), and what it does to targets still counts for the changes after it.
    pub(crate) fn check(&self, cs: &ChangeSet, taken_before: bool) -> Result<Admitted, String> {
        let mut next: BTreeMap<RecordKey, Record> = cs
            .ops
            .iter()
            .filter_map(record_op)
            .filter_map(|k| self.records.get(&k).map(|r| (k, r.clone().unwrap_or_else(|| Record::new(k.coll, k.rec)))))
            .collect();
        apply(self.schema, &mut next, cs);
        if taken_before {
            return Ok(Admitted(next));
        }
        let record = |key: &RecordKey| next.get(key).or_else(|| self.records.get(key).and_then(Option::as_ref));
        for op in &cs.ops {
            for (field, key) in targets(self.schema, op) {
                // Where the target's redirects lead (design §4.3), among records that exist (as a device reads it).
                let exists = |r: &&Record| r.created.is_some() || !r.fields.is_empty();
                let mut at = record(&key);
                for _ in 0..MAX_REDIRECT_HOPS {
                    match at.and_then(|r| r.redirect).and_then(|to| record(&RecordKey { coll: key.coll, rec: to })) {
                        Some(r) if exists(&r) => at = Some(r),
                        _ => break,
                    }
                }
                let live = at.is_some_and(|r| !r.is_deleted() && exists(&r));
                if !live {
                    let target = self.schema.by_id(key.coll).map_or("?", |c| c.name.as_str());
                    return Err(format!("missing_ref: {field} points at {}, no live record of `{target}`", key.rec));
                }
            }
        }
        Ok(Admitted(next))
    }

    /// Takes in a change [`StrictRefs::check`] passed, once it is accepted.
    pub(crate) fn admit(&mut self, admitted: Admitted) {
        for (key, rec) in admitted.0 {
            self.records.insert(key, Some(rec));
        }
    }
}

/// The records `cs` points strict refs at (a key per ref).
fn target_keys(schema: &Schema, cs: &ChangeSet) -> impl Iterator<Item = RecordKey> {
    cs.ops.iter().flat_map(|op| targets(schema, op)).map(|(_, key)| key)
}

/// The records a create, set or review pick points strict refs at, with the field's name (`rsvp.event`).
fn targets(schema: &Schema, op: &Op) -> Vec<(String, RecordKey)> {
    let Some(c) = schema.by_id(op.collection()) else { return Vec::new() };
    let written: Vec<(teisync_foundation::FieldTag, &Value)> = match op {
        Op::Create { fields, .. } => fields.iter().map(|(t, v)| (*t, v)).collect(),
        Op::Set { tag, value, .. } | Op::Resolve { tag, value, .. } => vec![(*tag, value)],
        _ => return Vec::new(),
    };
    written
        .into_iter()
        .filter_map(|(tag, value)| {
            let f = c.field_by_tag(tag).filter(|f| f.strict && !f.retired)?;
            let (FieldType::Ref(target), Value::Uuid(id)) = (&f.ty, value) else { return None };
            let coll = schema.collection(target)?.id;
            Some((format!("{}.{}", c.name, f.name), RecordKey { coll, rec: RecordId::from_bytes(*id) }))
        })
        .collect()
}
