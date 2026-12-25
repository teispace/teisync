//! Ops as JSON, named by the schema, for backends in any language:
//!
//! ```json
//! [{"op": "create", "collection": "post", "id": "0193…", "fields": {"body": "First post"}},
//!  {"op": "set", "collection": "post", "id": "0193…", "field": "body", "value": "Edited"},
//!  {"op": "add", "collection": "post", "id": "0193…", "field": "likes", "delta": 1},
//!  {"op": "set_add", "collection": "post", "id": "0193…", "field": "tags", "value": "work"},
//!  {"op": "delete", "collection": "post", "id": "0193…"},
//!  {"op": "restore", "collection": "post", "id": "0193…"},
//!  {"op": "redirect", "collection": "post", "id": "0193…", "to": "0192…"}]
//! ```
//!
//! Values follow the field's type: UUID text for ids and references, base64 is not used (bytes are arrays of
//! numbers), lists and sets are arrays.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value as Json;
use teisync_foundation::{CollectionId, ErrorKind, FieldTag, RecordId, Value};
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

/// A value as JSON, the way [`value`] reads it: ids as UUID text, bytes as arrays of numbers, lists and sets as
/// arrays, maps as objects, a file reference as `{"blob": "<hex>"}`, and floats that JSON can't hold as null.
pub fn value_json(v: &Value) -> Json {
    match v {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::I64(n) => Json::from(*n),
        Value::F64(f) => serde_json::Number::from_f64(*f).map_or(Json::Null, Json::Number),
        Value::Text(t) => Json::String(t.clone()),
        Value::Bytes(b) => Json::Array(b.iter().map(|x| Json::from(*x)).collect()),
        Value::Uuid(id) => Json::String(teisync_foundation::RecordId::from_bytes(*id).to_string()),
        Value::List(items) => Json::Array(items.iter().map(value_json).collect()),
        Value::Map(m) => Json::Object(m.iter().map(|(k, v)| (k.clone(), value_json(v))).collect()),
        Value::Blob(b) => serde_json::json!({ "blob": hex(&b.0) }),
    }
}

/// Lower-case hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The element type of a set or list field (for `set_add` and `set_remove`).
fn element(ty: &FieldType) -> &FieldType {
    match ty {
        FieldType::List(t) | FieldType::Set(t) => t,
        t => t,
    }
}

/// The type of a map field's values (each key's set in a `map<set>`, for `map_set_add`).
fn map_value(ty: &FieldType) -> &FieldType {
    match ty {
        FieldType::Map(t) => t,
        t => t,
    }
}

fn str_of<'a>(o: &'a serde_json::Map<String, Json>, k: &str) -> Result<&'a str, (ErrorKind, String)> {
    o.get(k).and_then(Json::as_str).ok_or_else(|| bad(format!("\"{k}\" is required")))
}

/// Ops from their JSON form. A request that writes part of a merge group (design §4.2) on a record writes all of
/// it: the server holds no device's view to fill in the rest from.
pub fn ops_from_json(schema: &Schema, j: &Json) -> Result<Vec<Op>, (ErrorKind, String)> {
    let list = j.as_array().ok_or_else(|| bad("expected an array of ops"))?;
    let ops = parse_ops(schema, list)?;
    let mut written: BTreeMap<(CollectionId, RecordId), BTreeSet<FieldTag>> = BTreeMap::new();
    for op in &ops {
        let tags: Vec<FieldTag> = match op {
            Op::Set { tag, .. } => vec![*tag],
            Op::Create { fields, .. } => fields.iter().map(|(t, _)| *t).collect(),
            _ => continue,
        };
        if let Some(rec) = op.record() {
            written.entry((op.collection(), rec)).or_default().extend(tags);
        }
    }
    for ((coll, _), tags) in &written {
        let Some(c) = schema.by_id(*coll) else { continue };
        let rest = c.merge_group_rest(tags);
        if !rest.is_empty() {
            let names: Vec<&str> = rest.iter().filter_map(|t| c.field_by_tag(*t)).map(|f| f.name.as_str()).collect();
            return Err(bad(format!("write the rest of the merge group too: {}.{}", c.name, names.join(", "))));
        }
    }
    Ok(ops)
}

fn parse_ops(schema: &Schema, list: &[Json]) -> Result<Vec<Op>, (ErrorKind, String)> {
    list.iter()
        .map(|item| {
            let o = item.as_object().ok_or_else(|| bad("each op is an object"))?;
            let coll: &Collection =
                schema.collection(str_of(o, "collection")?).ok_or_else(|| bad("unknown collection"))?;
            let rec: RecordId = str_of(o, "id")?.parse().map_err(|_| bad("bad record id"))?;
            // A backend may still name a renamed field by its old name (an alias).
            let field = |name: &str| coll.field_named(name).ok_or_else(|| bad(format!("unknown field {name}")));
            let named = || -> Result<_, (ErrorKind, String)> { field(str_of(o, "field")?) };
            let c = coll.id;
            Ok(match str_of(o, "op")? {
                "create" => {
                    let fields = o.get("fields").and_then(Json::as_object).map_or(Ok(Vec::new()), |m| {
                        m.iter().map(|(k, v)| field(k).and_then(|f| Ok((f.tag, value(&f.ty, v)?)))).collect()
                    })?;
                    Op::Create { coll: c, rec, fields }
                }
                // A resettable field's set goes at its generation, which the server fills in.
                "set" => {
                    let f = named()?;
                    Op::Set { coll: c, rec, tag: f.tag, value: value(&f.ty, o.get("value").unwrap_or(&Json::Null))? }
                }
                // A resettable `max` or `min` field started over (design §4.2): one past the field's generation,
                // which the server fills in, unless the backend names the generation.
                "reset" => {
                    let f = named()?;
                    if !f.resettable {
                        return Err(bad(format!("{}.{} isn't resettable", coll.name, f.name)));
                    }
                    let generation = match o.get("generation") {
                        None | Some(Json::Null) => crate::RESET_NEXT,
                        Some(g) => g.as_u64().ok_or_else(|| bad("\"generation\" is a whole number"))?,
                    };
                    let v = value(&f.ty, o.get("value").unwrap_or(&Json::Null))?;
                    Op::Reset { coll: c, rec, tag: f.tag, generation, value: v }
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
                // One key of a `map<counter>` or a `map<set>` (design §4.2).
                "map_add" => {
                    let delta = o.get("delta").and_then(Json::as_i64).ok_or_else(|| bad("\"delta\" is required"))?;
                    Op::MapAdd { coll: c, rec, tag: named()?.tag, key: str_of(o, "key")?.to_owned(), delta }
                }
                "map_set_add" => {
                    let f = named()?;
                    Op::MapSetAdd {
                        coll: c,
                        rec,
                        tag: f.tag,
                        key: str_of(o, "key")?.to_owned(),
                        elem: value(element(map_value(&f.ty)), o.get("value").unwrap_or(&Json::Null))?,
                    }
                }
                "delete" => Op::Delete { coll: c, rec },
                "restore" => Op::Restore { coll: c, rec },
                "redirect" => {
                    let to: RecordId = str_of(o, "to")?.parse().map_err(|_| bad("bad record id in \"to\""))?;
                    Op::Redirect { coll: c, rec, to }
                }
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

    use super::{ops_from_json, value_json};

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
            {"op": "delete", "collection": "post", "id": id},
            {"op": "redirect", "collection": "post", "id": id, "to": "0193a1b2-0000-7000-8000-000000000000"}
        ]);
        let ops = ops_from_json(&schema, &j).unwrap();
        assert!(matches!(&ops[0], Op::Create { fields, .. } if fields == &vec![(FieldTag(3), Value::from("hi"))]));
        assert!(matches!(ops[1], Op::Add { tag: FieldTag(1), delta: 2, .. }));
        assert!(matches!(&ops[2], Op::SetAdd { elem: Value::Text(t), .. } if t == "work"));
        assert!(matches!(ops[3], Op::Delete { .. }));
        assert!(matches!(ops[4], Op::Redirect { to, .. } if to.as_bytes()[15] == 0));

        let v = Value::List(vec![Value::Null, Value::F64(f64::NAN), Value::Bytes(vec![1, 2]), Value::Uuid([0; 16])]);
        assert_eq!(value_json(&v), serde_json::json!([null, null, [1, 2], "00000000-0000-0000-0000-000000000000"]));

        let renamed = Schema::from_toml(
            "version = 2\n[collections.post]\nid = 1\nfields = { text = { tag = 3, type = \"text\", aliases = [\"body\"] } }",
        )
        .unwrap();
        let old_name = serde_json::json!([
            {"op": "create", "collection": "post", "id": id, "fields": {"body": "hi"}},
            {"op": "set", "collection": "post", "id": id, "field": "body", "value": "edited"}
        ]);
        let ops = ops_from_json(&renamed, &old_name).unwrap();
        assert!(matches!(&ops[0], Op::Create { fields, .. } if fields == &vec![(FieldTag(3), Value::from("hi"))]));
        assert!(matches!(ops[1], Op::Set { tag: FieldTag(3), .. }), "a backend may name a field by its alias");

        for bad in [
            serde_json::json!([{"op": "set", "collection": "nope", "id": id, "field": "body", "value": "x"}]),
            serde_json::json!([{"op": "set", "collection": "post", "id": id, "field": "body", "value": 3}]),
            serde_json::json!([{"op": "set", "collection": "post", "id": "x", "field": "body", "value": "x"}]),
            serde_json::json!([{"op": "zap", "collection": "post", "id": id}]),
            serde_json::json!([{"op": "redirect", "collection": "post", "id": id}]),
            serde_json::json!({"op": "delete"}),
        ] {
            assert!(ops_from_json(&schema, &bad).is_err(), "{bad}");
        }
    }

    /// A resettable field (design §4.2): `reset` goes one past the field's generation unless the backend names one;
    /// `set` stays a set (the server writes it at the field's generation).
    #[test]
    fn a_resettable_field_takes_reset() {
        let schema = Schema::from_toml(
            "version = 1\n[collections.p]\nid = 1\nfields = { best = { tag = 1, type = \"i64\", merge = \"max\", \
             resettable = true }, top = { tag = 2, type = \"i64\", merge = \"max\" } }",
        )
        .unwrap();
        let id = "0193a1b2-0000-7000-8000-000000000001";
        let op = |op: &str, f: &str, g: serde_json::Value| serde_json::json!([{"op": op, "collection": "p", "id": id, "field": f, "value": 5, "generation": g}]);
        let ops = ops_from_json(&schema, &op("reset", "best", 2.into())).unwrap();
        assert!(matches!(ops[0], Op::Reset { tag: FieldTag(1), generation: 2, value: Value::I64(5), .. }));
        let ops = ops_from_json(&schema, &op("reset", "best", serde_json::Value::Null)).unwrap();
        assert!(matches!(ops[0], Op::Reset { generation: crate::RESET_NEXT, .. }));
        assert!(matches!(ops_from_json(&schema, &op("set", "best", 0.into())).unwrap()[0], Op::Set { .. }));
        assert!(ops_from_json(&schema, &op("reset", "top", 1.into())).unwrap_err().1.contains("isn't resettable"));
        assert!(ops_from_json(&schema, &op("reset", "best", "x".into())).is_err());
    }

    /// One key of a `map<counter>` or a `map<set>`: `map_add` and `map_set_add` name the key, and the element takes
    /// the type of the key's set.
    #[test]
    fn typed_map_keys_take_their_ops() {
        let schema = Schema::from_toml(
            "version = 1\n[collections.p]\nid = 1\nfields = { votes = { tag = 1, type = \"map<i64>\", merge = \
             \"map<counter>\" }, who = { tag = 2, type = \"map<set<uuid>>\", merge = \"map<set>\" } }",
        )
        .unwrap();
        let id = "0193a1b2-0000-7000-8000-000000000001";
        let ops = ops_from_json(
            &schema,
            &serde_json::json!([
                {"op": "map_add", "collection": "p", "id": id, "field": "votes", "key": "yes", "delta": -2},
                {"op": "map_set_add", "collection": "p", "id": id, "field": "who", "key": "up", "value": id},
            ]),
        )
        .unwrap();
        assert!(matches!(&ops[0], Op::MapAdd { tag: FieldTag(1), key, delta: -2, .. } if key == "yes"));
        assert!(matches!(&ops[1], Op::MapSetAdd { tag: FieldTag(2), key, elem: Value::Uuid(_), .. } if key == "up"));
        let missing = serde_json::json!([{"op": "map_add", "collection": "p", "id": id, "field": "votes", "delta": 1}]);
        assert!(ops_from_json(&schema, &missing).unwrap_err().1.contains("\"key\" is required"));
    }

    /// A backend writes a merge group whole (design §4.2): the server has no device's view to fill in the rest.
    #[test]
    fn a_merge_group_is_written_whole() {
        let schema = Schema::from_toml(
            "version = 1\n[collections.p]\nid = 1\nfields = { lat = { tag = 1, type = \"f64\", merge_group = \"at\" }, \
             lon = { tag = 2, type = \"f64\", merge_group = \"at\" } }",
        )
        .unwrap();
        let id = "0193a1b2-0000-7000-8000-000000000001";
        let set = |f: &str| serde_json::json!({"op": "set", "collection": "p", "id": id, "field": f, "value": 1.0});
        let e = ops_from_json(&schema, &serde_json::json!([set("lat")])).unwrap_err();
        assert!(e.1.contains("p.lon"), "{e:?}");
        assert_eq!(ops_from_json(&schema, &serde_json::json!([set("lat"), set("lon")])).unwrap().len(), 2);
        let create = serde_json::json!({"op": "create", "collection": "p", "id": id, "fields": {"lon": 2.0}});
        assert!(ops_from_json(&schema, &serde_json::json!([create.clone()])).is_err());
        assert_eq!(ops_from_json(&schema, &serde_json::json!([create, set("lat")])).unwrap().len(), 2);
    }
}
