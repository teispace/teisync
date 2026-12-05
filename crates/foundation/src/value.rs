//! Field values. Design §4.1: `null | bool | i64 | f64 | text | bytes | uuid | list | map | blob_ref`.

use std::cmp::Ordering;
use std::collections::BTreeMap;

/// A file reference in its encoded form (the `blobs` crate defines and reads it).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct BlobRefBytes(pub Vec<u8>);

/// One field's value.
#[derive(Clone, PartialEq, Debug, Default)]
pub enum Value {
    /// No value.
    #[default]
    Null,
    /// True or false.
    Bool(bool),
    /// A 64-bit integer.
    I64(i64),
    /// A 64-bit float.
    F64(f64),
    /// UTF-8 text.
    Text(String),
    /// Raw bytes.
    Bytes(Vec<u8>),
    /// A 16-byte id (a reference to a record, space, account…).
    Uuid([u8; 16]),
    /// An ordered list.
    List(Vec<Value>),
    /// A map with text keys, kept sorted so its encoding is canonical.
    Map(BTreeMap<String, Value>),
    /// A file reference.
    Blob(BlobRefBytes),
}

impl Value {
    /// Orders two values for the `max` and `min` merge kinds: numbers numerically (integers and floats together),
    /// text and bytes lexicographically, booleans false < true, ids by bytes. `None` when they can't be compared,
    /// in which case the merge keeps the current value.
    pub fn cmp_for_merge(&self, other: &Self) -> Option<Ordering> {
        use Value as V;
        Some(match (self, other) {
            (V::I64(a), V::I64(b)) => a.cmp(b),
            (V::F64(a), V::F64(b)) => a.total_cmp(b),
            #[allow(clippy::cast_precision_loss)]
            (V::I64(a), V::F64(b)) => (*a as f64).total_cmp(b),
            #[allow(clippy::cast_precision_loss)]
            (V::F64(a), V::I64(b)) => a.total_cmp(&(*b as f64)),
            (V::Text(a), V::Text(b)) => a.cmp(b),
            (V::Bytes(a), V::Bytes(b)) => a.cmp(b),
            (V::Bool(a), V::Bool(b)) => a.cmp(b),
            (V::Uuid(a), V::Uuid(b)) => a.cmp(b),
            _ => return None,
        })
    }

    /// Whether this is [`Value::Null`].
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Self::I64(v)
    }
}
impl From<f64> for Value {
    fn from(v: f64) -> Self {
        Self::F64(v)
    }
}
impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Self::Text(v.to_owned())
    }
}
impl From<String> for Value {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}
impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Self {
        Self::Bytes(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_order() {
        assert_eq!(Value::I64(3).cmp_for_merge(&Value::F64(2.5)), Some(Ordering::Greater));
        assert_eq!(Value::from("b").cmp_for_merge(&Value::from("a")), Some(Ordering::Greater));
        assert_eq!(Value::Null.cmp_for_merge(&Value::I64(1)), None);
        assert!(Value::default().is_null());
    }
}
