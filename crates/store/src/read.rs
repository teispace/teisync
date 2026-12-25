//! Reads: records by id, lists, kv entries, and read-only SQL.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, params};
use teisync_foundation::{RecordId, SpaceId, Stamp, Value, collect_map};
use teisync_merge::{KvEntry, Record};
use teisync_schema::{Collection, CollectionKind, sqlite};

use crate::authors::{Author, Authors};
use crate::codec::{dec, from_sql};
use crate::sql::Cached;
use crate::{Store, StoreError};

/// A record as an app reads it.
#[derive(Clone, PartialEq, Debug)]
pub struct Row {
    /// Its space.
    pub space: SpaceId,
    /// Its id.
    pub id: RecordId,
    /// Whether it's in Trash.
    pub deleted: bool,
    /// Its create stamp (the author's device).
    pub created: Option<Stamp>,
    /// Its newest write (the last writer's device).
    pub updated: Stamp,
    /// The account that created it (design §14.1, G1), when this device knows it: the account of the create stamp's
    /// device.
    pub created_by: Option<Author>,
    /// The account of its newest write (the last writer), when this device knows it.
    pub updated_by: Option<Author>,
    /// Live field values by name (absent when never written).
    pub fields: BTreeMap<String, Value>,
    /// The id asked for, when it was redirected to this record (design §4.3): [`Store::get`] of a duplicate answers
    /// with the record that stands for it.
    pub redirected_from: Option<RecordId>,
    /// The record that stands for this one, when a redirect made it a duplicate (design §4.3; read with
    /// [`Store::get_raw`], or when this device doesn't hold that record).
    pub redirect_to: Option<RecordId>,
}

pub use teisync_merge::MAX_REDIRECT_HOPS;

impl Row {
    fn from_record(space: SpaceId, c: &Collection, r: &Record, authors: &mut Authors<'_>) -> Result<Self, StoreError> {
        let fields = collect_map(
            c.live_fields().into_iter().filter_map(|f| r.get(f.tag).map(|v| (f.name.clone(), v))).collect(),
        );
        let (created_by, updated_by) = authors.of_record(space, r)?;
        Ok(Self {
            space,
            id: r.id,
            deleted: r.is_deleted(),
            created: r.created,
            updated: r.updated,
            created_by,
            updated_by,
            fields,
            redirected_from: None,
            redirect_to: r.redirect,
        })
    }

    /// A field's value, or `Null`.
    pub fn get(&self, field: &str) -> Value {
        self.fields.get(field).cloned().unwrap_or_default()
    }
}

impl Store {
    fn table(&self, name: &str) -> Result<&Collection, StoreError> {
        self.schema
            .collection(name)
            .filter(|c| c.kind != CollectionKind::Kv)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: name.into() })
    }

    /// A record (also when in Trash). A record redirected to another (design §4.3) answers with the one that stands
    /// for it, marked [`Row::redirected_from`], when this device holds that one; [`Store::get_raw`] reads it as it is.
    pub fn get(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<Option<Row>, StoreError> {
        let c = self.table(coll)?;
        let Some(mut rec) = self.record(space, c, id)? else { return Ok(None) };
        for _ in 0..MAX_REDIRECT_HOPS {
            match rec.redirect.map(|to| self.record(space, c, to)).transpose()?.flatten() {
                Some(next) => rec = next,
                None => break,
            }
        }
        let mut authors = Authors::new(self)?;
        let mut row = Row::from_record(space, c, &rec, &mut authors)?;
        row.redirected_from = (row.id != id).then_some(id);
        Ok(Some(row))
    }

    /// A record as it is, also one redirected to another (whose fields stay as they were, for recovery).
    pub fn get_raw(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<Option<Row>, StoreError> {
        let c = self.table(coll)?;
        let mut authors = Authors::new(self)?;
        self.record(space, c, id)?.map(|r| Row::from_record(space, c, &r, &mut authors)).transpose()
    }

    /// The id that stands for record `id` of `coll` (design §4.3): the end of its redirects among the records this
    /// device holds, or `id` itself.
    pub fn resolve(&self, space: SpaceId, coll: &str, id: RecordId) -> Result<RecordId, StoreError> {
        let c = self.table(coll)?;
        let mut at = id;
        for _ in 0..MAX_REDIRECT_HOPS {
            let next: Option<Option<Vec<u8>>> = self
                .conn
                .row(
                    &format!("SELECT _redirect FROM {} WHERE _space = ?1 AND id = ?2", sqlite::table_name(c)),
                    params![space.as_bytes(), at.as_bytes()],
                    |r| r.get(0),
                )
                .optional()?;
            match next.flatten().and_then(|b| RecordId::from_slice(&b)) {
                Some(to) => at = to,
                None => break,
            }
        }
        Ok(at)
    }

    /// A record's visible state.
    fn record(&self, space: SpaceId, c: &Collection, id: RecordId) -> Result<Option<Record>, StoreError> {
        let meta: Option<Option<Vec<u8>>> = self
            .conn
            .row(
                &format!("SELECT _meta FROM {} WHERE _space = ?1 AND id = ?2", sqlite::table_name(c)),
                params![space.as_bytes(), id.as_bytes()],
                |r| r.get(0),
            )
            .optional()?;
        meta.flatten().map(|b| dec::<Record>(&b)).transpose()
    }

    /// The records of a collection in a space, oldest first; `trash` lists deleted ones instead. Records redirected to
    /// another (design §4.3) are left out.
    pub fn list(&self, space: SpaceId, coll: &str, trash: bool) -> Result<Vec<Row>, StoreError> {
        self.list_rows(space, coll, trash, false)
    }

    /// [`Store::list`], with the records redirected to another too when `redirected` (an export keeps them).
    pub(crate) fn list_rows(
        &self,
        space: SpaceId,
        coll: &str,
        trash: bool,
        redirected: bool,
    ) -> Result<Vec<Row>, StoreError> {
        let c = self.table(coll)?;
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT _meta FROM {} WHERE _space = ?1 AND _deleted = ?2 AND (?3 OR _redirect IS NULL) \
             ORDER BY _created_hlc, id",
            sqlite::table_name(c)
        ))?;
        let rows = st.query_map(params![space.as_bytes(), i64::from(trash), redirected], |r| r.get::<_, Vec<u8>>(0))?;
        let mut authors = Authors::new(self)?;
        rows.map(|b| Row::from_record(space, c, &dec::<Record>(&b?)?, &mut authors)).collect()
    }

    /// A kv entry's value (absent when deleted or expired, or older than its collection's `ttl_ms`).
    pub fn kv_get(&self, space: SpaceId, coll: &str, key: &[u8]) -> Result<Option<Value>, StoreError> {
        let (c, ttl) = self.kv_coll(coll)?;
        let b: Option<Vec<u8>> = self
            .conn
            .row(
                "SELECT entry FROM _ts_kv WHERE space = ?1 AND coll = ?2 AND key = ?3",
                params![space.as_bytes(), c, key],
                |r| r.get(0),
            )
            .optional()?;
        let now = self.now_ms();
        Ok(b.map(|b| dec::<KvEntry>(&b)).transpose()?.and_then(|e| e.read_within(now, ttl).cloned()))
    }

    /// Every live entry of a kv collection, by key.
    pub fn kv_entries(&self, space: SpaceId, coll: &str) -> Result<BTreeMap<Vec<u8>, Value>, StoreError> {
        let (c, ttl) = self.kv_coll(coll)?;
        let now = self.now_ms();
        let mut st =
            self.conn.prepare_cached("SELECT key, entry FROM _ts_kv WHERE space = ?1 AND coll = ?2 ORDER BY key")?;
        let rows =
            st.query_map(params![space.as_bytes(), c], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = BTreeMap::new();
        for r in rows {
            let (k, e) = r?;
            if let Some(v) = dec::<KvEntry>(&e)?.read_within(now, ttl) {
                out.insert(k, v.clone());
            }
        }
        Ok(out)
    }

    /// A kv collection's id and how long its entries live after their write.
    fn kv_coll(&self, name: &str) -> Result<(u32, Option<u64>), StoreError> {
        self.schema
            .collection(name)
            .filter(|c| c.kind == CollectionKind::Kv)
            .map(|c| (c.id.0, c.kv_ttl_ms()))
            .ok_or_else(|| StoreError::Unknown { what: "kv collection", name: name.into() })
    }

    /// Runs read-only SQL over the typed tables (`c_<collection>`). Anything that writes is refused.
    pub fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Vec<Value>>, StoreError> {
        let mut st = self.conn.prepare(sql)?;
        if !st.readonly() {
            return Err(StoreError::Invalid("raw SQL must not write; use Store::write".into()));
        }
        let n = st.column_count();
        // Text binds as plain text (not JSON) so `WHERE textcol = ?` matches; lists and maps bind as JSON.
        let params = args.iter().map(|v| crate::codec::to_column(v, &teisync_schema::FieldType::Text));
        let mut rows = st.query(rusqlite::params_from_iter(params))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push((0..n).map(|i| r.get_ref(i).map(from_sql)).collect::<Result<_, _>>()?);
        }
        Ok(out)
    }
}
