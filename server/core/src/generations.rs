//! Resettable `max` and `min` (design §4.2) in readable and server spaces. A reset writes one generation past the
//! one its writer showed, so the server refuses a `Reset` more than [`MAX_GENERATION_SKIP`] past the field's
//! generation (`invalid`, `generation_skip`): otherwise one write near `u64::MAX` would put the field out of reach of
//! every later reset. The margin lets a device's offline resets through after one of them was refused (each counted
//! from the one before). It also fills in the generation of the backend's writes, which can't read it: a `set` of a
//! resettable field writes at the field's generation, and a `reset` at [`RESET_NEXT`] one past it. Private spaces
//! aren't read by the server; there members are trusted with the generations they write.

use std::collections::BTreeMap;

use teisync_foundation::FieldTag;
use teisync_merge::{ChangeSet, FieldState, Op};
use teisync_schema::Schema;
use teisync_storage::{RecordKey, SpaceWrite};

use crate::CoreError;
use crate::stored::Stored;

/// The generation a backend's `Reset` names to go one past the field's (a reset that starts it over). No real
/// generation gets there: the server refuses one more than one past the field's.
pub const RESET_NEXT: u64 = u64::MAX;

/// How far past a field's generation a reset may go: a device's resets of one field made offline, counted on from
/// one the server may have refused.
pub const MAX_GENERATION_SKIP: u64 = 1 << 16;

/// A resettable field of a record.
type Key = (RecordKey, FieldTag);

/// The resettable fields `ops` write, and the record keys they are on.
fn written(schema: &Schema, ops: &[Op]) -> Vec<Key> {
    ops.iter()
        .filter_map(|op| {
            let (Op::Reset { coll, rec, tag, .. } | Op::Set { coll, rec, tag, .. }) = op else { return None };
            let f = schema.by_id(*coll)?.field_by_tag(*tag)?;
            f.resettable.then_some((RecordKey { coll: *coll, rec: *rec }, *tag))
        })
        .collect()
}

/// The stored generation of each of `keys`' fields (0 before any reset).
async fn current<W: SpaceWrite + Send>(
    w: &mut W,
    stored: &mut Stored,
    keys: &[Key],
) -> Result<BTreeMap<Key, u64>, CoreError> {
    let mut out: BTreeMap<Key, u64> = keys.iter().map(|k| (*k, 0)).collect();
    stored
        .each(w, keys.iter().map(|(k, _)| *k).collect(), |key, rec| {
            for ((_, tag), at) in out.range_mut((key, FieldTag(0))..=(key, FieldTag(u32::MAX))) {
                *at = rec.as_ref().and_then(|r| r.fields.get(tag)).map_or(0, FieldState::generation);
            }
            Ok(())
        })
        .await?;
    Ok(out)
}

/// One push's view of the generations of the resettable fields it writes, as the changes admitted so far leave them.
pub(crate) struct Generations(BTreeMap<Key, u64>);

/// The generations a change leaves the fields it resets at.
pub(crate) struct Admitted(BTreeMap<Key, u64>);

impl Generations {
    /// Reads the generations of the resettable fields `changes` reset: `None` when they reset none.
    pub(crate) async fn load<'c, W: SpaceWrite + Send>(
        w: &mut W,
        stored: &mut Stored,
        schema: &Schema,
        changes: impl IntoIterator<Item = &'c ChangeSet>,
    ) -> Result<Option<Self>, CoreError> {
        let ops: Vec<Op> =
            changes.into_iter().flat_map(|cs| &cs.ops).filter(|op| matches!(op, Op::Reset { .. })).cloned().collect();
        let keys = written(schema, &ops);
        if keys.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self(current(w, stored, &keys).await?)))
    }

    /// Whether every reset of `cs` goes at most one generation past its field's, as the changes admitted before it
    /// and its own earlier ops leave it. Nothing changes until [`Generations::admit`].
    pub(crate) fn check(&self, schema: &Schema, cs: &ChangeSet) -> Result<Admitted, String> {
        let mut now: BTreeMap<Key, u64> = BTreeMap::new();
        for op in &cs.ops {
            let Op::Reset { coll, rec, tag, generation, .. } = op else { continue };
            let key = (RecordKey { coll: *coll, rec: *rec }, *tag);
            let Some(&at) = now.get(&key).or_else(|| self.0.get(&key)) else { continue };
            if *generation > at.saturating_add(MAX_GENERATION_SKIP) {
                let c = schema.by_id(*coll);
                let name = c.and_then(|c| c.field_by_tag(*tag)).map_or_else(|| tag.0.to_string(), |f| f.name.clone());
                return Err(format!(
                    "generation_skip: {}.{name} is at generation {at}; a reset writes at most {}",
                    c.map_or("?", |c| c.name.as_str()),
                    at.saturating_add(MAX_GENERATION_SKIP)
                ));
            }
            now.insert(key, at.max(*generation));
        }
        Ok(Admitted(now))
    }

    /// Takes in a change [`Generations::check`] passed, once it is accepted.
    pub(crate) fn admit(&mut self, admitted: Admitted) {
        self.0.extend(admitted.0);
    }
}

/// The backend's `ops` with the generations it can't read filled in: a `set` of a resettable field becomes a
/// `Reset` at the field's generation, and a `Reset` at [`RESET_NEXT`] goes one past it (each op seeing the ones
/// before it).
pub(crate) async fn fill<W: SpaceWrite + Send>(
    w: &mut W,
    stored: &mut Stored,
    schema: &Schema,
    ops: Vec<Op>,
) -> Result<Vec<Op>, CoreError> {
    let keys = written(schema, &ops);
    if keys.is_empty() {
        return Ok(ops);
    }
    let mut at = current(w, stored, &keys).await?;
    Ok(ops
        .into_iter()
        .map(|op| {
            let (coll, rec, tag, value, next) = match op {
                Op::Set { coll, rec, tag, value } => (coll, rec, tag, value, false),
                Op::Reset { coll, rec, tag, generation: RESET_NEXT, value } => (coll, rec, tag, value, true),
                // A reset at a generation the backend names: the ops after it see it.
                op @ Op::Reset { coll, rec, tag, generation, .. } => {
                    if let Some(g) = at.get_mut(&(RecordKey { coll, rec }, tag)) {
                        *g = (*g).max(generation);
                    }
                    return op;
                }
                op => return op,
            };
            let Some(g) = at.get_mut(&(RecordKey { coll, rec }, tag)) else {
                // Not a resettable field: as it came (validation refuses a reset of one).
                return if next {
                    Op::Reset { coll, rec, tag, generation: RESET_NEXT, value }
                } else {
                    Op::Set { coll, rec, tag, value }
                };
            };
            if next {
                *g = g.saturating_add(1);
            }
            Op::Reset { coll, rec, tag, generation: *g, value }
        })
        .collect())
}
