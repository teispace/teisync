//! Full-text search on the device (design §14.2 B6): an FTS5 index per table collection that lists `fts` fields,
//! inside the store's database (so encrypted with it, §7.5), never on the server.
//!
//! Collection `id` gets `_ts_fts_<id>` (FTS5, one column `c0`, `c1`… per `fts` field, in order) and
//! `_ts_fts_<id>_ids` (the FTS rowid of each record by space and id). Triggers on `c_<name>` keep both in step with
//! the table in the same transaction, so every path that changes what a record shows updates the index: local
//! writes, remote applies, snapshots, window and rule evictions, purges of a left space, visibility drops. A record
//! in Trash (`_deleted`) or gone has no entry. The index holds what the table holds: fields the server withholds
//! from this account never reach the device, and `local` fields (which never leave it) are indexed like any other.
//!
//! What the index is built from (format version, tokenizer, table and fields) is kept in `_ts_meta` as `fts:<id>`.
//! When a schema changes it, the store drops the index and builds it again from the table as it opens.

use std::collections::BTreeMap;

use rusqlite::{Connection, params};
use teisync_foundation::{RecordId, SpaceId};
use teisync_schema::{Collection, CollectionKind, FieldType, Schema, sqlite};

use crate::sql::Cached;
use crate::{Store, StoreError};

/// Bumped when the index layout or what goes into it changes: every index is built again.
const FORMAT: u32 = 1;

/// The FTS5 tokenizer: Unicode words with diacritics folded, combining marks kept inside words (Devanagari vowel
/// signs, virama and nasal marks are marks, so without `M*` they would split a word).
const TOKENIZE: &str = "unicode61 remove_diacritics 2 categories 'L* N* Co M*'";

/// Hits returned when a search doesn't say how many.
pub const SEARCH_DEFAULT_LIMIT: u32 = 20;

/// The most hits one search returns.
pub const SEARCH_MAX_LIMIT: u32 = 1000;

/// The most words a snippet holds.
pub const SNIPPET_MAX_TOKENS: u32 = 64;

/// How a search marks up the excerpt of each hit ([`Store::search`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Snippet {
    /// Put before each matched word.
    pub open: String,
    /// Put after each matched word.
    pub close: String,
    /// Put where the excerpt cuts the text.
    pub ellipsis: String,
    /// The most words in the excerpt (1 to [`SNIPPET_MAX_TOKENS`]; 0 takes 16).
    pub tokens: u32,
}

impl Default for Snippet {
    fn default() -> Self {
        Self { open: "[".into(), close: "]".into(), ellipsis: "…".into(), tokens: 16 }
    }
}

/// One record a search found.
#[derive(Clone, PartialEq, Debug)]
pub struct SearchHit {
    /// Its space.
    pub space: SpaceId,
    /// Its id.
    pub id: RecordId,
    /// How well it matches (BM25, higher is better); hits come best first.
    pub score: f64,
    /// An excerpt of the field that matched best, when the search asked for one.
    pub snippet: Option<String>,
}

fn index(c: &Collection) -> String {
    format!("_ts_fts_{}", c.id.0)
}

fn ids(c: &Collection) -> String {
    format!("_ts_fts_{}_ids", c.id.0)
}

fn meta_key(coll: u32) -> String {
    format!("fts:{coll}")
}

/// What collection `c`'s index is built from; `None` when it has none.
fn spec(c: &Collection) -> Option<String> {
    (c.kind == CollectionKind::Table && !c.fts.is_empty())
        .then(|| format!("{FORMAT}\n{TOKENIZE}\n{}\n{}", sqlite::table_name(c), c.fts.join(",")))
}

/// Builds, rebuilds or drops the search indexes so they match `schema`. Runs in the open's transaction, after the
/// collection tables have their columns.
pub(crate) fn prepare(conn: &Connection, schema: &Schema) -> Result<(), StoreError> {
    let built: BTreeMap<u32, Vec<u8>> = {
        let mut st = conn.prepare("SELECT k, v FROM _ts_meta WHERE k >= 'fts:' AND k < 'fts;'")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<Vec<u8>>>(1)?)))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (k, v) = row?;
            if let Some(id) = k.strip_prefix("fts:").and_then(|n| n.parse().ok()) {
                out.insert(id, v.unwrap_or_default());
            }
        }
        out
    };
    let wanted: BTreeMap<u32, (&Collection, String)> =
        schema.collections.values().filter_map(|c| Some((c.id.0, (c, spec(c)?)))).collect();
    for (id, spec) in &built {
        if wanted.get(id).is_none_or(|(_, s)| s.as_bytes() != spec.as_slice()) {
            drop_index(conn, *id)?;
        }
    }
    for (id, (c, spec)) in &wanted {
        if built.get(id).is_none_or(|b| b.as_slice() != spec.as_bytes()) {
            build(conn, c, spec)?;
        }
    }
    Ok(())
}

/// Drops collection `coll`'s index: its triggers, tables and spec.
fn drop_index(conn: &Connection, coll: u32) -> Result<(), StoreError> {
    conn.execute_batch(&format!(
        "DROP TRIGGER IF EXISTS _ts_fts_{coll}_ai; DROP TRIGGER IF EXISTS _ts_fts_{coll}_ad; \
         DROP TRIGGER IF EXISTS _ts_fts_{coll}_au; DROP TABLE IF EXISTS _ts_fts_{coll}; \
         DROP TABLE IF EXISTS _ts_fts_{coll}_ids;"
    ))?;
    conn.execute("DELETE FROM _ts_meta WHERE k = ?1", [meta_key(coll)])?;
    Ok(())
}

/// Drops every search index (a wipe): their rows first, so `secure_delete` zeroes them, then the tables.
pub(crate) fn drop_all(conn: &Connection) -> Result<(), StoreError> {
    let colls: Vec<u32> = {
        let mut st = conn.prepare("SELECT k FROM _ts_meta WHERE k >= 'fts:' AND k < 'fts;'")?;
        let keys = st.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
        keys.iter().filter_map(|k| k.strip_prefix("fts:").and_then(|n| n.parse().ok())).collect()
    };
    for coll in colls {
        let exists = |name: &str| -> rusqlite::Result<bool> {
            conn.query_row("SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = ?1)", [name], |r| r.get(0))
        };
        if exists(&format!("_ts_fts_{coll}"))? {
            conn.execute(&format!("DELETE FROM _ts_fts_{coll}"), [])?;
        }
        drop_index(conn, coll)?;
    }
    Ok(())
}

/// The text field `name` of row `row` (`new`, `old`, or a table alias) gives the index. Lists and sets are stored as
/// JSON: their items are indexed, not the JSON, so escapes don't run into the next word and snippets show the words.
fn text_of(c: &Collection, row: &str, name: &str) -> String {
    let col = format!("{row}.{}", sqlite::quote(name));
    match c.fields.get(name).map(|f| &f.ty) {
        Some(FieldType::List(_) | FieldType::Set(_)) => {
            format!("(CASE WHEN json_valid({col}) THEN (SELECT group_concat(value, ' ') FROM json_each({col})) END)")
        }
        _ => col,
    }
}

/// Creates collection `c`'s index and triggers, and indexes the records the table holds.
fn build(conn: &Connection, c: &Collection, spec: &str) -> Result<(), StoreError> {
    let cid = c.id.0;
    drop_index(conn, cid)?;
    let (t, f, i) = (sqlite::table_name(c), index(c), ids(c));
    let cols: Vec<String> = (0..c.fts.len()).map(|n| format!("c{n}")).collect();
    let cols = cols.join(", ");
    let fields = |row: &str| c.fts.iter().map(|n| text_of(c, row, n)).collect::<Vec<_>>().join(", ");
    // Drops the entry of the record `row` (`new` or `old`) names.
    let unindex = |row: &str| {
        format!(
            "DELETE FROM {f} WHERE rowid = (SELECT rid FROM {i} WHERE space = {row}._space AND id = {row}.id); \
             DELETE FROM {i} WHERE space = {row}._space AND id = {row}.id;"
        )
    };
    // Indexes the record `new` holds, unless it is in Trash.
    let reindex = format!(
        "INSERT INTO {i} (space, id) SELECT new._space, new.id WHERE new._deleted = 0; \
         INSERT INTO {f} (rowid, {cols}) SELECT rid, {} FROM {i} WHERE new._deleted = 0 AND space = new._space \
         AND id = new.id;",
        fields("new")
    );
    let watched =
        ["_space", "id", "_deleted"].into_iter().map(str::to_owned).chain(c.fts.iter().map(|n| sqlite::quote(n)));
    conn.execute_batch(&format!(
        "CREATE VIRTUAL TABLE {f} USING fts5({cols}, tokenize = \"{TOKENIZE}\"); \
         CREATE TABLE {i} (rid INTEGER PRIMARY KEY, space BLOB NOT NULL, id BLOB NOT NULL, UNIQUE (space, id)); \
         INSERT INTO {i} (space, id) SELECT _space, id FROM {t} WHERE _deleted = 0; \
         INSERT INTO {f} (rowid, {cols}) SELECT x.rid, {} FROM {t} r JOIN {i} x ON x.space = r._space AND x.id = r.id \
           WHERE r._deleted = 0; \
         CREATE TRIGGER _ts_fts_{cid}_ai AFTER INSERT ON {t} BEGIN {} {reindex} END; \
         CREATE TRIGGER _ts_fts_{cid}_ad AFTER DELETE ON {t} BEGIN {} END; \
         CREATE TRIGGER _ts_fts_{cid}_au AFTER UPDATE OF {} ON {t} BEGIN {} {reindex} END;",
        fields("r"),
        // `INSERT OR REPLACE` doesn't fire the delete trigger for the row it replaces.
        unindex("new"),
        unindex("old"),
        watched.collect::<Vec<_>>().join(", "),
        unindex("old"),
    ))?;
    conn.execute("INSERT INTO _ts_meta (k, v) VALUES (?1, ?2)", params![meta_key(cid), spec.as_bytes()])?;
    Ok(())
}

/// The FTS5 query for what a person typed: every word must match, the last one as a prefix unless the text ends
/// with a space (search as you type). Words are quoted, so FTS5's own syntax never applies; `None` when there is no
/// word to look for.
fn match_expr(text: &str) -> Option<String> {
    let words: Vec<&str> = text.split_whitespace().filter(|w| w.chars().any(char::is_alphanumeric)).collect();
    let prefix = !text.ends_with(char::is_whitespace);
    let last = words.len().checked_sub(1)?;
    Some(
        words
            .iter()
            .enumerate()
            .map(|(n, w)| {
                let star = if prefix && n == last { "*" } else { "" };
                format!("\"{}\"{star}", w.replace('"', "\"\""))
            })
            .collect::<Vec<_>>()
            .join(" AND "),
    )
}

impl Store {
    /// Searches the records of table collection `collection` this device holds, in `space` or in every space, for
    /// `text` (design §14.2 B6): records whose `fts` fields hold every word, the last one as a prefix unless the
    /// text ends with a space, best first (BM25), at most `limit` (0 takes [`SEARCH_DEFAULT_LIMIT`], at most
    /// [`SEARCH_MAX_LIMIT`]). Case and diacritics don't matter; FTS5 query syntax in `text` is taken as words. Text
    /// with no word finds nothing. Records in Trash aren't found.
    ///
    /// It reads only the device's own index, so it works offline and never asks the server: private spaces stay
    /// private. `snippet` asks for an excerpt of the best field of each hit.
    pub fn search(
        &self,
        space: Option<SpaceId>,
        collection: &str,
        text: &str,
        limit: u32,
        snippet: Option<&Snippet>,
    ) -> Result<Vec<SearchHit>, StoreError> {
        let c = self
            .schema
            .collection(collection)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: collection.to_owned() })?;
        if spec(c).is_none() {
            return Err(StoreError::Invalid(format!("collection `{collection}` lists no fts fields")));
        }
        let Some(expr) = match_expr(text) else { return Ok(Vec::new()) };
        let limit = if limit == 0 { SEARCH_DEFAULT_LIMIT } else { limit.min(SEARCH_MAX_LIMIT) };
        let (fts, map) = (index(c), ids(c));
        let excerpt = if snippet.is_some() { format!("snippet({fts}, -1, ?4, ?5, ?6, ?7)") } else { "NULL".into() };
        let sql = format!(
            "SELECT {map}.space, {map}.id, {fts}.rank, {excerpt} FROM {fts} JOIN {map} ON {map}.rid = {fts}.rowid \
             WHERE {fts} MATCH ?1 AND (?2 IS NULL OR {map}.space = ?2) ORDER BY {fts}.rank LIMIT ?3"
        );
        let space = space.map(|s| s.as_bytes().to_vec());
        let mut st = self.conn.prepare_cached(&sql)?;
        let row = |r: &rusqlite::Row<'_>| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, f64>(2)?, r.get::<_, Option<String>>(3)?))
        };
        let rows: Vec<_> = match snippet {
            Some(marks) => {
                let tokens = if marks.tokens == 0 { 16 } else { marks.tokens.min(SNIPPET_MAX_TOKENS) };
                st.query_map(params![expr, space, limit, marks.open, marks.close, marks.ellipsis, tokens], row)?
                    .collect::<Result<_, _>>()?
            }
            None => st.query_map(params![expr, space, limit], row)?.collect::<Result<_, _>>()?,
        };
        rows.into_iter()
            .map(|(s, id, rank, snippet)| {
                Ok(SearchHit {
                    space: SpaceId::from_slice(&s).ok_or_else(|| StoreError::Corrupt("space id".into()))?,
                    id: RecordId::from_slice(&id).ok_or_else(|| StoreError::Corrupt("record id".into()))?,
                    score: -rank,
                    snippet,
                })
            })
            .collect()
    }

    /// How many records collection `collection`'s search index holds (tests, the simulator's checks).
    #[doc(hidden)]
    pub fn search_indexed(&self, collection: &str) -> Result<u64, StoreError> {
        let c = self
            .schema
            .collection(collection)
            .ok_or_else(|| StoreError::Unknown { what: "collection", name: collection.to_owned() })?;
        if spec(c).is_none() {
            return Ok(0);
        }
        let n: i64 = self.conn.row(&format!("SELECT count(*) FROM {}", index(c)), [], |r| r.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::match_expr;

    #[test]
    fn typed_text_becomes_quoted_words() {
        assert_eq!(match_expr("kath"), Some("\"kath\"*".into()));
        assert_eq!(match_expr("hello wor"), Some("\"hello\" AND \"wor\"*".into()));
        assert_eq!(match_expr("hello world "), Some("\"hello\" AND \"world\"".into()));
        assert_eq!(match_expr("say \"hi\" OR NOT"), Some("\"say\" AND \"\"\"hi\"\"\" AND \"OR\" AND \"NOT\"*".into()));
        assert_eq!(match_expr("  - * "), None);
        assert_eq!(match_expr(""), None);
        assert_eq!(match_expr("नमस्ते"), Some("\"नमस्ते\"*".into()));
    }
}
