//! Field values as JSON, typed by the schema: what a person, a backend or another tool reads (the export format,
//! design §8b).
//!
//! Ids and references are UUID text, bytes are arrays of numbers, lists and sets are arrays, maps are objects, and
//! floats JSON can't hold (NaN, infinities) are null. Files are objects the caller writes and reads (the export
//! names the file inside its archive); they are never the encoded file reference, which holds the file's key.
//!
//! A value with no declared type (a field of type `any`, a kv entry's value, an append item) can't say which it
//! is in plain JSON, so [`untyped_json`] writes bytes as `{"$bytes": [...]}` and ids as `{"$uuid": "..."}`; the rest
//! is plain (text, integers as `i64`, other numbers as `f64`, arrays as lists, objects as maps). [`json_value`] reads
//! both back.

use serde_json::{Map, Value as Json};
use teisync_foundation::{BlobRefBytes, RecordId, Value, collect_map};

use crate::FieldType;

/// Writes a file reference as JSON.
pub type FileOut<'a> = &'a mut dyn FnMut(&BlobRefBytes) -> Json;

/// Reads a file object back into a file reference (`None`: not a file object).
pub type FileIn<'a> = &'a mut dyn FnMut(&Map<String, Json>) -> Option<Result<Value, String>>;

/// A value as JSON. `file` writes a file reference.
pub fn value_json(v: &Value, file: FileOut<'_>) -> Json {
    match v {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::I64(n) => Json::from(*n),
        Value::F64(f) => serde_json::Number::from_f64(*f).map_or(Json::Null, Json::Number),
        Value::Text(t) => Json::String(t.clone()),
        Value::Bytes(b) => Json::Array(b.iter().map(|x| Json::from(*x)).collect()),
        Value::Uuid(id) => Json::String(RecordId::from_bytes(*id).to_string()),
        Value::List(items) => Json::Array(items.iter().map(|i| value_json(i, file)).collect()),
        Value::Map(m) => Json::Object(collect_map(m.iter().map(|(k, v)| (k.clone(), value_json(v, file))).collect())),
        Value::Blob(b) => file(b),
    }
}

/// A value of a field of type `ty` as JSON: plain where the type says what it is, tagged where it doesn't
/// ([`untyped_json`] for `any`, also inside lists, sets and maps of `any`).
pub fn field_json(ty: &FieldType, v: &Value, file: FileOut<'_>) -> Json {
    match (ty, v) {
        (FieldType::Any, v) => untyped_json(v, file),
        (FieldType::List(t) | FieldType::Set(t), Value::List(items)) => {
            Json::Array(items.iter().map(|i| field_json(t, i, file)).collect())
        }
        (FieldType::Map(t), Value::Map(m)) => {
            Json::Object(collect_map(m.iter().map(|(k, v)| (k.clone(), field_json(t, v, file))).collect()))
        }
        (_, v) => value_json(v, file),
    }
}

/// A value with no declared type as JSON: bytes as `{"$bytes": [...]}` and ids as `{"$uuid": "..."}`, so they read
/// back as bytes and ids; the rest as [`value_json`] writes it.
pub fn untyped_json(v: &Value, file: FileOut<'_>) -> Json {
    match v {
        Value::Bytes(_) => serde_json::json!({ "$bytes": value_json(v, file) }),
        Value::Uuid(_) => serde_json::json!({ "$uuid": value_json(v, file) }),
        Value::List(items) => Json::Array(items.iter().map(|i| untyped_json(i, file)).collect()),
        Value::Map(m) => Json::Object(collect_map(m.iter().map(|(k, v)| (k.clone(), untyped_json(v, file))).collect())),
        v => value_json(v, file),
    }
}

/// A JSON value as the field type `ty` wants it, the way [`value_json`] writes it. `file` reads a file object: it
/// gets every object in a `blob` field, and objects in `any` fields (returning `None` there leaves them maps).
pub fn json_value(ty: &FieldType, j: &Json, file: FileIn<'_>) -> Result<Value, String> {
    let bad = |what: &str| Err(format!("expected {what}"));
    Ok(match (ty, j) {
        (_, Json::Null) => Value::Null,
        (FieldType::Bool, Json::Bool(b)) => Value::Bool(*b),
        (FieldType::I64, Json::Number(n)) => match n.as_i64() {
            Some(n) => Value::I64(n),
            None => return bad("an integer"),
        },
        (FieldType::F64, Json::Number(n)) => match n.as_f64() {
            Some(f) => Value::F64(f),
            None => return bad("a number"),
        },
        (FieldType::Text, Json::String(s)) => Value::Text(s.clone()),
        (FieldType::Uuid | FieldType::Ref(_), Json::String(s)) => match s.parse::<RecordId>() {
            Ok(id) => Value::Uuid(*id.as_bytes()),
            Err(_) => return bad("a UUID"),
        },
        (FieldType::Bytes, Json::Array(a)) => match bytes(a) {
            Some(b) => Value::Bytes(b),
            None => return bad("bytes (numbers 0 to 255)"),
        },
        (FieldType::Blob, Json::Object(o)) => match file(o) {
            Some(v) => v?,
            None => return bad("a file"),
        },
        (FieldType::List(t) | FieldType::Set(t), Json::Array(a)) => {
            Value::List(a.iter().map(|x| json_value(t, x, file)).collect::<Result<_, _>>()?)
        }
        (FieldType::Map(t), Json::Object(o)) => Value::Map(collect_map(
            o.iter().map(|(k, x)| Ok((k.clone(), json_value(t, x, file)?))).collect::<Result<_, String>>()?,
        )),
        (FieldType::Any, j) => any(j, file)?,
        _ => return Err("the value doesn't fit the field's type".into()),
    })
}

/// An untyped JSON value.
fn any(j: &Json, file: FileIn<'_>) -> Result<Value, String> {
    Ok(match j {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Number(n) => match n.as_i64() {
            Some(i) => Value::I64(i),
            None => Value::F64(n.as_f64().unwrap_or(f64::NAN)),
        },
        Json::String(s) => Value::Text(s.clone()),
        Json::Array(a) => Value::List(a.iter().map(|x| any(x, file)).collect::<Result<_, _>>()?),
        Json::Object(o) => match (o.len(), o.get("$bytes"), o.get("$uuid")) {
            (1, Some(Json::Array(a)), _) => Value::Bytes(bytes(a).ok_or("expected bytes (numbers 0 to 255)")?),
            (1, _, Some(Json::String(id))) => {
                Value::Uuid(*id.parse::<RecordId>().map_err(|_| "expected a UUID".to_string())?.as_bytes())
            }
            _ => match file(o) {
                Some(v) => v?,
                None => Value::Map(collect_map(
                    o.iter().map(|(k, x)| Ok((k.clone(), any(x, file)?))).collect::<Result<_, String>>()?,
                )),
            },
        },
    })
}

fn bytes(a: &[Json]) -> Option<Vec<u8>> {
    a.iter().map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok())).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn no_file(_: &Map<String, Json>) -> Option<Result<Value, String>> {
        None
    }

    #[test]
    fn typed_values_round_trip() {
        let id = RecordId::from_bytes([7; 16]);
        let cases = [
            (FieldType::Bool, Value::Bool(true)),
            (FieldType::I64, Value::I64(-42)),
            (FieldType::F64, Value::F64(1.5)),
            (FieldType::Text, Value::Text("hi".into())),
            (FieldType::Bytes, Value::Bytes(vec![0, 1, 255])),
            (FieldType::Uuid, Value::Uuid(*id.as_bytes())),
            (FieldType::Ref("note".into()), Value::Uuid(*id.as_bytes())),
            (FieldType::Set(Box::new(FieldType::Text)), Value::List(vec!["a".into(), "b".into()])),
            (FieldType::Map(Box::new(FieldType::I64)), Value::Map(BTreeMap::from([("k".into(), Value::I64(3))]))),
            (FieldType::Text, Value::Null),
        ];
        for (ty, v) in cases {
            let j = value_json(&v, &mut |_| Json::Null);
            assert_eq!(json_value(&ty, &j, &mut no_file).unwrap(), v, "{ty:?}");
        }
        assert_eq!(value_json(&Value::Uuid(*id.as_bytes()), &mut |_| Json::Null), Json::String(id.to_string()));
    }

    #[test]
    fn files_go_through_the_callbacks() {
        let blob = Value::Blob(BlobRefBytes(vec![1, 2, 3]));
        let j = value_json(&blob, &mut |b| serde_json::json!({ "file": format!("files/{}", b.0.len()) }));
        assert_eq!(j, serde_json::json!({ "file": "files/3" }));
        let mut back = |o: &Map<String, Json>| {
            o.get("file").map(|f| if f == "files/3" { Ok(blob.clone()) } else { Err("no such file".to_string()) })
        };
        assert_eq!(json_value(&FieldType::Blob, &j, &mut back).unwrap(), blob);
        assert_eq!(json_value(&FieldType::Any, &j, &mut back).unwrap(), blob);
        // An object that isn't a file stays a map in an `any` field, and is refused in a `blob` one.
        let m = serde_json::json!({ "a": 1 });
        assert_eq!(
            json_value(&FieldType::Any, &m, &mut back).unwrap(),
            Value::Map(BTreeMap::from([("a".into(), 1i64.into())]))
        );
        assert!(json_value(&FieldType::Blob, &m, &mut back).is_err());
    }

    #[test]
    fn untyped_values_keep_their_kind() {
        let id = RecordId::from_bytes([3; 16]);
        let v = Value::List(vec![
            Value::Bytes(vec![1, 2]),
            Value::Uuid(*id.as_bytes()),
            Value::Text("t".into()),
            Value::Map(BTreeMap::from([("b".into(), Value::Bytes(vec![9]))])),
        ]);
        let j = untyped_json(&v, &mut |_| Json::Null);
        assert_eq!(j[0], serde_json::json!({ "$bytes": [1, 2] }));
        assert_eq!(j[1], serde_json::json!({ "$uuid": id.to_string() }));
        assert_eq!(json_value(&FieldType::Any, &j, &mut no_file).unwrap(), v);
        // Typed by the schema: plain where the type is known, tagged inside `any`.
        let ty = FieldType::Map(Box::new(FieldType::Any));
        let m = Value::Map(BTreeMap::from([("k".into(), Value::Bytes(vec![5]))]));
        let j = field_json(&ty, &m, &mut |_| Json::Null);
        assert_eq!(j, serde_json::json!({ "k": { "$bytes": [5] } }));
        assert_eq!(json_value(&ty, &j, &mut no_file).unwrap(), m);
        assert_eq!(field_json(&FieldType::Bytes, &Value::Bytes(vec![5]), &mut |_| Json::Null), serde_json::json!([5]));
    }

    #[test]
    fn wrong_shapes_are_refused() {
        assert!(json_value(&FieldType::I64, &serde_json::json!("1"), &mut no_file).is_err());
        assert!(json_value(&FieldType::I64, &serde_json::json!(1.5), &mut no_file).is_err());
        assert!(json_value(&FieldType::Uuid, &serde_json::json!("nope"), &mut no_file).is_err());
        assert!(json_value(&FieldType::Bytes, &serde_json::json!([256]), &mut no_file).is_err());
        assert_eq!(json_value(&FieldType::Any, &serde_json::json!(2.5), &mut no_file).unwrap(), Value::F64(2.5));
        assert_eq!(value_json(&Value::F64(f64::NAN), &mut |_| Json::Null), Json::Null);
    }
}
