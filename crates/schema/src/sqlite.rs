//! Device tables for a schema (design §8b).
//!
//! Each `table` collection becomes a real SQLite table `c_<name>`: an `id` key, the header columns, `_meta` (the full merge
//! state, including fields from newer schemas), `_redirect` (the record that stands for this one when a redirect made
//! it a duplicate, design §4.3: apps join through `COALESCE(_redirect, id)`), and one typed column per live field so
//! apps can index and query them. Lists, sets, maps and `any` are stored as JSON text so SQLite's JSON functions work
//! on them. `append` collections become `c_<name>` with one row per chunk, except those with a parent: their series
//! chunks live in the store's `_ts_series` table. `kv` collections share the store's `_ts_kv` table. Neither needs
//! DDL here.
//!
//! Names come from the validated schema (lower_snake_case), so they are safe to put in SQL.

use crate::model::{Collection, CollectionKind, FieldType, Schema};

/// The table name of a collection.
pub fn table_name(c: &Collection) -> String {
    format!("c_{}", c.name)
}

/// A column name quoted for SQL, so a field may be named like a keyword (`order`, `default`, `in`). Field
/// names are lowercase letters, digits and `_` (checked by the parser), so nothing needs escaping.
pub fn quote(name: &str) -> String {
    format!("\"{name}\"")
}

/// The SQLite column type of a field type.
pub fn column_type(ty: &FieldType) -> &'static str {
    match ty {
        FieldType::Bool | FieldType::I64 => "INTEGER",
        FieldType::F64 => "REAL",
        FieldType::Text | FieldType::List(_) | FieldType::Set(_) | FieldType::Map(_) | FieldType::Any => "TEXT",
        FieldType::Bytes | FieldType::Uuid | FieldType::Ref(_) | FieldType::Blob => "BLOB",
    }
}

/// `CREATE TABLE` and `CREATE INDEX` statements for one collection. Idempotent (`IF NOT EXISTS`).
pub fn collection_ddl(c: &Collection) -> Vec<String> {
    let t = table_name(c);
    let header = "id BLOB NOT NULL, _space BLOB NOT NULL, _deleted INTEGER NOT NULL DEFAULT 0, \
                  _created_hlc INTEGER, _updated_hlc INTEGER, _meta BLOB, _redirect BLOB";
    // A record that moves keeps its id, so the key is (space, id); `__id` finds a record by id alone.
    let key = "PRIMARY KEY (_space, id)";
    match c.kind {
        CollectionKind::Kv => Vec::new(),
        CollectionKind::Append if c.parent.is_some() => Vec::new(),
        CollectionKind::Append => vec![
            format!("CREATE TABLE IF NOT EXISTS {t} ({header}, items BLOB NOT NULL, {key}) WITHOUT ROWID"),
            format!("CREATE INDEX IF NOT EXISTS {t}__time ON {t}(_space, _created_hlc)"),
        ],
        CollectionKind::Table => {
            let cols: String = std::iter::once(header.to_owned())
                .chain(c.live_fields().into_iter().map(|f| format!("{} {}", quote(&f.name), column_type(&f.ty))))
                .chain(std::iter::once(key.to_owned()))
                .collect::<Vec<_>>()
                .join(", ");
            let mut out = vec![
                format!("CREATE TABLE IF NOT EXISTS {t} ({cols}) WITHOUT ROWID"),
                format!("CREATE INDEX IF NOT EXISTS {t}__id ON {t}(id)"),
            ];
            for (name, fields) in &c.indexes {
                let cols = fields.iter().map(|f| quote(f)).collect::<Vec<_>>().join(", ");
                out.push(format!("CREATE INDEX IF NOT EXISTS \"{t}_{name}\" ON {t}(_space, {cols})"));
            }
            out
        }
    }
}

/// Columns a newer schema adds to an existing table (`ALTER TABLE … ADD COLUMN`). Columns are never dropped or
/// retyped: a retired field's column stays and is no longer written.
pub fn added_columns(old: &Collection, new: &Collection) -> Vec<String> {
    let t = table_name(new);
    new.live_fields()
        .into_iter()
        .filter(|f| !old.fields.contains_key(&f.name))
        .map(|f| format!("ALTER TABLE {t} ADD COLUMN {} {}", quote(&f.name), column_type(&f.ty)))
        .collect()
}

/// Columns of live fields renamed since the table was made (`ALTER TABLE … RENAME COLUMN`): a field whose column
/// is missing from `existing` takes over the column of one of its aliases, values and indexes included.
pub fn renamed_columns(c: &Collection, existing: &[String]) -> Vec<String> {
    let t = table_name(c);
    let has = |name: &str| existing.iter().any(|e| e == name);
    c.live_fields()
        .into_iter()
        .filter(|f| !has(&f.name))
        .filter_map(|f| {
            // Never a header column (the parser refuses `id` as an alias).
            let from = f.aliases.iter().find(|a| *a != "id" && has(a))?;
            Some(format!("ALTER TABLE {t} RENAME COLUMN {} TO {}", quote(from), quote(&f.name)))
        })
        .collect()
}

/// Every statement for a schema, in collection order.
pub fn schema_ddl(s: &Schema) -> Vec<String> {
    s.collections.values().flat_map(collection_ddl).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_columns_and_indexes() {
        let s = Schema::from_toml(
            r#"version = 1
[collections.note]
id = 1
fields = { title = { tag = 1, type = "text" }, words = { tag = 2, type = "f64" }, tags = { tag = 3, type = "set<text>" }, gone = { tag = 4, type = "text", retired = true } }
indexes = { by_km = ["words"] }
[collections.points]
id = 2
kind = "append"
[collections.prefs]
id = 3
kind = "kv"
"#,
        )
        .unwrap();
        let ddl = schema_ddl(&s);
        assert_eq!(ddl.len(), 5);
        assert!(ddl.iter().any(|d| d.contains("c_note__id ON c_note(id)")));
        let note = ddl.iter().find(|d| d.contains("TABLE IF NOT EXISTS c_note")).unwrap();
        assert!(note.contains("\"title\" TEXT") && note.contains("\"words\" REAL") && note.contains("\"tags\" TEXT"));
        assert!(!note.contains("gone"));
        assert!(ddl.iter().any(|d| d.contains("\"c_note_by_km\" ON c_note(_space, \"words\")")));
        assert!(ddl.iter().any(|d| d.contains("c_points (") && d.contains("items BLOB")));
    }

    #[test]
    fn newer_schema_adds_columns_only() {
        let a = Schema::from_toml("version=1\n[collections.n]\nid=1\nfields={a={tag=1,type=\"text\"}}").unwrap();
        let b = Schema::from_toml(
            "version=2\n[collections.n]\nid=1\nfields={a={tag=1,type=\"text\"},b={tag=2,type=\"i64\"}}",
        )
        .unwrap();
        assert_eq!(
            added_columns(&a.collections["n"], &b.collections["n"]),
            vec!["ALTER TABLE c_n ADD COLUMN \"b\" INTEGER"]
        );
    }
}
