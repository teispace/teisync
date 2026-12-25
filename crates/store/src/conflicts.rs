//! Open conflicts of `review` fields, for an app to show and settle (design §5): values written concurrently, none
//! after seeing the others, wait beside the one shown until someone picks with [`crate::Writer::resolve`].

use rusqlite::{OptionalExtension, params};
use teisync_foundation::{RecordId, SpaceId, Value};
use teisync_merge::{FieldState, MergeKind, Record};
use teisync_schema::{CollectionKind, sqlite};

use crate::codec::dec;
use crate::sql::Cached;
use crate::{Store, StoreError};

/// One `review` field with values waiting beside the one shown.
#[derive(Clone, PartialEq, Debug)]
pub struct Conflict {
    /// The field.
    pub field: String,
    /// The value shown until someone picks (the newest write).
    pub shown: Value,
    /// The other values written concurrently, oldest first.
    pub others: Vec<Value>,
}

fn open(c: &teisync_schema::Collection, r: &Record) -> Vec<Conflict> {
    c.live_fields()
        .into_iter()
        .filter(|f| f.merge == MergeKind::Review)
        .filter_map(|f| match r.fields.get(&f.tag) {
            Some(FieldState::Review { value, conflicts, .. }) if !conflicts.is_empty() => Some(Conflict {
                field: f.name.clone(),
                shown: value.clone(),
                others: conflicts.values().cloned().collect(),
            }),
            _ => None,
        })
        .collect()
}

impl Store {
    fn review_table(&self, coll: &str) -> Result<&teisync_schema::Collection, StoreError> {
        self.schema
            .collection(coll)
            .filter(|c| c.kind != CollectionKind::Kv)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: coll.into() })
    }

    /// A record's open conflicts, by field; empty when it has none (or doesn't exist).
    pub fn conflicts(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<Vec<Conflict>, StoreError> {
        let c = self.review_table(coll)?;
        let meta: Option<Option<Vec<u8>>> = self
            .conn
            .row(
                &format!("SELECT _meta FROM {} WHERE _space = ?1 AND id = ?2", sqlite::table_name(c)),
                params![space.as_bytes(), id.as_bytes()],
                |r| r.get(0),
            )
            .optional()?;
        match meta.flatten() {
            Some(b) => Ok(open(c, &dec::<Record>(&b)?)),
            None => Ok(Vec::new()),
        }
    }

    /// The records of a collection in a space with open conflicts, oldest first (Trash left out).
    pub fn conflicted(&self, space: SpaceId, coll: &str) -> Result<Vec<RecordId>, StoreError> {
        let c = self.review_table(coll)?;
        if !c.live_fields().iter().any(|f| f.merge == MergeKind::Review) {
            return Ok(Vec::new());
        }
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT _meta FROM {} WHERE _space = ?1 AND _deleted = 0 ORDER BY _created_hlc, id",
            sqlite::table_name(c)
        ))?;
        let rows = st.query_map(params![space.as_bytes()], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for b in rows {
            let r: Record = dec(&b?)?;
            if !open(c, &r).is_empty() {
                out.push(r.id);
            }
        }
        Ok(out)
    }
}
