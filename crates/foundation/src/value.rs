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
    /// Orders two values for the `max` and `min` merge kinds: numbers numerically and exactly (integers and floats
    /// together, so `2^53 + 1 > 2^53 as f64`; `-0.0 == 0.0`; NaN above every number), text and bytes
    /// lexicographically, booleans false < true, ids by bytes. `None` when they can't be compared (different
    /// kinds, nulls, lists, maps, files): the merge then orders them by kind (see `teisync-merge`).
    pub fn cmp_for_merge(&self, other: &Self) -> Option<Ordering> {
        use Value as V;
        Some(match (self, other) {
            (V::I64(a), V::I64(b)) => a.cmp(b),
            (V::F64(a), V::F64(b)) => cmp_f64(*a, *b),
            (V::I64(a), V::F64(b)) => cmp_i64_f64(*a, *b),
            (V::F64(a), V::I64(b)) => cmp_i64_f64(*b, *a).reverse(),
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

/// Floats by value: `-0.0 == 0.0`, and every NaN equal to each other and above every number. A total order.
fn cmp_f64(a: f64, b: f64) -> Ordering {
    match (a.is_nan(), b.is_nan()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => a.partial_cmp(&b).unwrap_or(Ordering::Equal),
    }
}

/// An integer against a float, exactly (no rounding of the integer to a float).
fn cmp_i64_f64(a: i64, b: f64) -> Ordering {
    // 2^63 as a float: the first float above every i64.
    const LIMIT: f64 = 9_223_372_036_854_775_808.0;
    if b.is_nan() || b >= LIMIT {
        return Ordering::Less;
    }
    if b < -LIMIT {
        return Ordering::Greater;
    }
    let whole = b.trunc();
    // In range, so the cast is exact.
    #[allow(clippy::cast_possible_truncation)]
    match a.cmp(&(whole as i64)) {
        Ordering::Equal => cmp_f64(whole, b),
        o => o,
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
        // Exact across integers and floats: 2^53 + 1 is above the float 2^53, which equals the integer 2^53.
        let big = 9_007_199_254_740_992i64;
        assert_eq!(Value::I64(big + 1).cmp_for_merge(&Value::F64(big as f64)), Some(Ordering::Greater));
        assert_eq!(Value::I64(big).cmp_for_merge(&Value::F64(big as f64)), Some(Ordering::Equal));
        assert_eq!(Value::I64(i64::MAX).cmp_for_merge(&Value::F64(9.3e18)), Some(Ordering::Less));
        assert_eq!(Value::F64(-0.0).cmp_for_merge(&Value::I64(0)), Some(Ordering::Equal));
        assert_eq!(Value::I64(-2).cmp_for_merge(&Value::F64(-1.5)), Some(Ordering::Less));
        assert_eq!(Value::F64(f64::NAN).cmp_for_merge(&Value::F64(f64::INFINITY)), Some(Ordering::Greater));
        assert_eq!(Value::F64(-0.0).canonical(), Value::F64(0.0).canonical());
        assert_ne!(Value::from("a").canonical(), Value::Bytes(b"a".to_vec()).canonical());
    }
}
