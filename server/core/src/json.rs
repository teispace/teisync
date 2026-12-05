//! Ops as JSON, named by the schema, for backends in any language:
//!
//! ```json
//! [{"op": "create", "collection": "post", "id": "0193…", "fields": {"body": "First post"}},
//!  {"op": "set", "collection": "post", "id": "0193…", "field": "body", "value": "Edited"},
//!  {"op": "add", "collection": "post", "id": "0193…", "field": "likes", "delta": 1},
//!  {"op": "set_add", "collection": "post", "id": "0193…", "field": "tags", "value": "work"},
//!  {"op": "delete", "collection": "post", "id": "0193…"},
//!  {"op": "restore", "collection": "post", "id": "0193…"}]
//! ```
//!
//! Values follow the field's type: UUID text for ids and references, base64 is not used (bytes are arrays of
//! numbers), lists and sets are arrays.

use serde_json::Value as Json;
use teisync_foundation::{ErrorKind, RecordId, Value};
use teisync_merge::Op;
use teisync_schema::{Collection, FieldType, Schema};

fn bad(msg: impl Into<String>) -> (ErrorKind, String) {
    (ErrorKind::Invalid, msg.into())
}

/// A JSON value as the field type wants it.
pub fn value(ty: &FieldType, j: &Json) -> Result<Value, (ErrorKind, String)> {
    Ok(match (ty, j) {
        (_, Json::Null) => Value::Null,
        (FieldType::Bool, Json::Bool(b)) => Value::Bool(*b),
        (FieldType::I64, Json::Number(n)) => Value::I64(n.as_i64().ok_or_else(|| bad("expected an integer"))?),
        (FieldType::F64, Json::Number(n)) => Value::F64(n.as_f64().ok_or_else(|| bad("expected a number"))?),
        (FieldType::Text, Json::String(s)) => Value::Text(s.clone()),
        (FieldType::Uuid | FieldType::Ref(_), Json::String(s)) => {
            Value::Uuid(*s.parse::<uuid_text::Id>().map_err(|()| bad("expected a UUID"))?.as_bytes())
        }
        (FieldType::Bytes, Json::Array(a)) => Value::Bytes(
            a.iter()
                .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect::<Option<_>>()
                .ok_or_else(|| bad("expected bytes"))?,
        ),
        (FieldType::List(t) | FieldType::Set(t), Json::Array(a)) => {
            Value::List(a.iter().map(|x| value(t, x)).collect::<Result<_, _>>()?)
        }
        _ => return Err(bad("the value doesn't fit the field's type")),
    })
}

/// The element type of a set or list field (for `set_add` and `set_remove`).
fn element(ty: &FieldType) -> &FieldType {
    match ty {
        FieldType::List(t) | FieldType::Set(t) => t,
        t => t,
    }
}

fn str_of<'a>(o: &'a serde_json::Map<String, Json>, k: &str) -> Result<&'a str, (ErrorKind, String)> {
    o.get(k).and_then(Json::as_str).ok_or_else(|| bad(format!("\"{k}\" is required")))
}

/// Ops from their JSON form.
pub fn ops_from_json(schema: &Schema, j: &Json) -> Result<Vec<Op>, (ErrorKind, String)> {
    let list = j.as_array().ok_or_else(|| bad("expected an array of ops"))?;
    list.iter()
        .map(|item| {
            let o = item.as_object().ok_or_else(|| bad("each op is an object"))?;
            let coll: &Collection =
                schema.collection(str_of(o, "collection")?).ok_or_else(|| bad("unknown collection"))?;
            let rec: RecordId = str_of(o, "id")?.parse().map_err(|_| bad("bad record id"))?;
            let field = |name: &str| coll.fields.get(name).ok_or_else(|| bad(format!("unknown field {name}")));
            let named = || -> Result<_, (ErrorKind, String)> { field(str_of(o, "field")?) };
            let c = coll.id;
            Ok(match str_of(o, "op")? {
                "create" => {
                    let fields = o.get("fields").and_then(Json::as_object).map_or(Ok(Vec::new()), |m| {
                        m.iter().map(|(k, v)| field(k).and_then(|f| Ok((f.tag, value(&f.ty, v)?)))).collect()
                    })?;
                    Op::Create { coll: c, rec, fields }
                }
                "set" => {
                    let f = named()?;
                    Op::Set { coll: c, rec, tag: f.tag, value: value(&f.ty, o.get("value").unwrap_or(&Json::Null))? }
                }
                "add" => {
                    let delta = o.get("delta").and_then(Json::as_i64).ok_or_else(|| bad("\"delta\" is required"))?;
                    Op::Add { coll: c, rec, tag: named()?.tag, delta }
                }
                "set_add" => {
                    let f = named()?;
                    Op::SetAdd {
                        coll: c,
                        rec,
                        tag: f.tag,
                        elem: value(element(&f.ty), o.get("value").unwrap_or(&Json::Null))?,
                    }
                }
                "delete" => Op::Delete { coll: c, rec },
                "restore" => Op::Restore { coll: c, rec },
                other => return Err(bad(format!("unknown op {other}"))),
            })
        })
        .collect()
}

/// UUID text without a dependency.
mod uuid_text {
    /// A parsed UUID.
    pub(super) struct Id([u8; 16]);

    impl Id {
        pub(super) const fn as_bytes(&self) -> &[u8; 16] {
            &self.0
        }
    }

    impl std::str::FromStr for Id {
        type Err = ();
        fn from_str(s: &str) -> Result<Self, ()> {
            let hex: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
            if hex.len() != 32 {
                return Err(());
            }
            let mut out = [0u8; 16];
            for (i, b) in out.iter_mut().enumerate() {
                let pair = std::str::from_utf8(&hex[i * 2..i * 2 + 2]).map_err(|_| ())?;
                *b = u8::from_str_radix(pair, 16).map_err(|_| ())?;
            }
            Ok(Self(out))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use teisync_foundation::{FieldTag, Value};
    use teisync_merge::Op;
    use teisync_schema::Schema;

    use super::ops_from_json;

    const SCHEMA: &str = r#"
version = 1
[collections.post]
id = 1
fields = { likes = { tag = 1, type = "i64", merge = "counter" }, tags = { tag = 2, type = "set<text>", merge = "set" }, body = { tag = 3, type = "text" } }
"#;

    #[test]
    fn ops_by_name() {
        let schema = Schema::from_toml(SCHEMA).unwrap();
        let id = "0193a1b2-0000-7000-8000-000000000001";
        let j = serde_json::json!([
            {"op": "create", "collection": "post", "id": id, "fields": {"body": "hi"}},
            {"op": "add", "collection": "post", "id": id, "field": "likes", "delta": 2},
            {"op": "set_add", "collection": "post", "id": id, "field": "tags", "value": "work"},
            {"op": "delete", "collection": "post", "id": id}
        ]);
        let ops = ops_from_json(&schema, &j).unwrap();
        assert!(matches!(&ops[0], Op::Create { fields, .. } if fields == &vec![(FieldTag(3), Value::from("hi"))]));
        assert!(matches!(ops[1], Op::Add { tag: FieldTag(1), delta: 2, .. }));
        assert!(matches!(&ops[2], Op::SetAdd { elem: Value::Text(t), .. } if t == "work"));
        assert!(matches!(ops[3], Op::Delete { .. }));

        for bad in [
            serde_json::json!([{"op": "set", "collection": "nope", "id": id, "field": "body", "value": "x"}]),
            serde_json::json!([{"op": "set", "collection": "post", "id": id, "field": "body", "value": 3}]),
            serde_json::json!([{"op": "set", "collection": "post", "id": "x", "field": "body", "value": "x"}]),
            serde_json::json!([{"op": "zap", "collection": "post", "id": id}]),
            serde_json::json!({"op": "delete"}),
        ] {
            assert!(ops_from_json(&schema, &bad).is_err(), "{bad}");
        }
    }
}
