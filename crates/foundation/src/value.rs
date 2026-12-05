//! Field values. Design §4.1: `null | bool | i64 | f64 | text | bytes | uuid | list | map | blob_ref`.

use std::cmp::Ordering;
use std::collections::BTreeMap;

/// A file reference in its encoded form (the `blobs` crate defines and reads it).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct BlobRefBytes(pub Vec<u8>);

/// One field's value.
#[derive(Clone, PartialEq, Debug, Default, serde::Serialize, serde::Deserialize)]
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

    /// Appends the canonical encoding: one tag byte, then the payload (big-endian numbers, length-prefixed text,
    /// bytes, lists and maps, maps in key order). Equal values always encode equally, so it serves as a set or
    /// map key and as hash input. It is not the wire format (protobuf, in `teisync-proto`).
    pub fn encode_canonical(&self, out: &mut Vec<u8>) {
        fn len(out: &mut Vec<u8>, n: usize) {
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
        match self {
            Self::Null => out.push(0),
            Self::Bool(b) => out.extend_from_slice(&[1, u8::from(*b)]),
            Self::I64(v) => {
                out.push(2);
                out.extend_from_slice(&v.to_be_bytes());
            }
            Self::F64(v) => {
                out.push(3);
                // One NaN, and -0.0 == 0.0, so equal numbers share one encoding.
                let v = if v.is_nan() {
                    f64::NAN
                } else if *v == 0.0 {
                    0.0
                } else {
                    *v
                };
                out.extend_from_slice(&v.to_bits().to_be_bytes());
            }
            Self::Text(t) => {
                out.push(4);
                len(out, t.len());
                out.extend_from_slice(t.as_bytes());
            }
            Self::Bytes(b) => {
                out.push(5);
                len(out, b.len());
                out.extend_from_slice(b);
            }
            Self::Uuid(u) => {
                out.push(6);
                out.extend_from_slice(u);
            }
            Self::List(items) => {
                out.push(7);
                len(out, items.len());
                for i in items {
                    i.encode_canonical(out);
                }
            }
            Self::Map(m) => {
                out.push(8);
                len(out, m.len());
                for (k, v) in m {
                    len(out, k.len());
                    out.extend_from_slice(k.as_bytes());
                    v.encode_canonical(out);
                }
            }
            Self::Blob(b) => {
                out.push(9);
                len(out, b.0.len());
                out.extend_from_slice(&b.0);
            }
        }
    }

    /// The canonical encoding as a new buffer.
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_canonical(&mut out);
        out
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
        assert_eq!(Value::F64(-0.0).canonical(), Value::F64(0.0).canonical());
        assert_ne!(Value::from("a").canonical(), Value::Bytes(b"a".to_vec()).canonical());
    }
}
