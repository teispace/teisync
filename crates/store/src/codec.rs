//! Encoding stored state (postcard) and turning values into SQLite column values.

use rusqlite::types::Value as Sql;
use serde::{Serialize, de::DeserializeOwned};
use teisync_foundation::Value;
use teisync_schema::FieldType;

use crate::StoreError;

pub(crate) fn enc<T: Serialize>(v: &T) -> Result<Vec<u8>, StoreError> {
    postcard::to_stdvec(v).map_err(|e| StoreError::Corrupt(e.to_string()))
}

pub(crate) fn dec<T: DeserializeOwned>(b: &[u8]) -> Result<T, StoreError> {
    postcard::from_bytes(b).map_err(|e| StoreError::Corrupt(e.to_string()))
}

/// A field value as its typed column stores it.
pub(crate) fn to_column(v: &Value, ty: &FieldType) -> Sql {
    match (v, ty) {
        (Value::Null, _) => Sql::Null,
        (Value::Bool(b), _) => Sql::Integer(i64::from(*b)),
        (Value::I64(i), _) => Sql::Integer(*i),
        (Value::F64(f), _) => Sql::Real(*f),
        (Value::Text(t), FieldType::Text) => Sql::Text(t.clone()),
        (Value::Bytes(b), _) => Sql::Blob(b.clone()),
        (Value::Uuid(u), _) => Sql::Blob(u.to_vec()),
        (Value::Blob(b), _) => Sql::Blob(b.0.clone()),
        (v, _) => Sql::Text(to_json(v).to_string()),
    }
}

/// A value as JSON, for list, set, map and `any` columns (so SQLite's JSON functions work on them).
pub(crate) fn to_json(v: &Value) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::I64(i) => J::from(*i),
        Value::F64(f) => serde_json::Number::from_f64(*f).map_or(J::Null, J::Number),
        Value::Text(t) => J::String(t.clone()),
        Value::Bytes(b) | Value::Blob(teisync_foundation::BlobRefBytes(b)) => J::String(hex(b)),
        Value::Uuid(u) => J::String(hex(u)),
        Value::List(items) => J::Array(items.iter().map(to_json).collect()),
        Value::Map(m) => {
            J::Object(teisync_foundation::collect_map(m.iter().map(|(k, v)| (k.clone(), to_json(v))).collect()))
        }
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// A SQLite value read back by a raw query.
pub(crate) fn from_sql(v: rusqlite::types::ValueRef<'_>) -> Value {
    use rusqlite::types::ValueRef as R;
    match v {
        R::Null => Value::Null,
        R::Integer(i) => Value::I64(i),
        R::Real(f) => Value::F64(f),
        R::Text(t) => Value::Text(String::from_utf8_lossy(t).into_owned()),
        R::Blob(b) => Value::Bytes(b.to_vec()),
    }
}
