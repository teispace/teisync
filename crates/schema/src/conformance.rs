//! Rule cases as data (`conformance/rules.toml`, design §14.1 Rules): the server's tests and the devices' run the
//! same cases, so both sides refuse the same changes. Test support (feature `conformance`).

use std::collections::BTreeMap;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use teisync_foundation::{FieldTag, RecordId, Value};
use teisync_merge::Op;

use crate::model::{Collection, FieldType, Schema};

/// The rule cases (`conformance/rules.toml`).
pub const RULES: &str = include_str!("../conformance/rules.toml");

/// A schema and the cases run against it.
#[derive(Debug)]
pub struct Suite {
    /// The schema's text.
    pub schema_text: String,
    /// The schema.
    pub schema: Schema,
    /// The cases, in order.
    pub cases: Vec<Case>,
}

/// One change, by one role, in a readable space of one kind.
#[derive(Debug, Clone)]
pub struct Case {
    /// What it shows.
    pub name: String,
    /// The space kind.
    pub kind: String,
    /// The author's role id.
    pub role: u16,
    /// The ops, in order.
    pub ops: Vec<CaseOp>,
    /// Whether the change is taken.
    pub allowed: bool,
    /// Whether a server holding the space's rules policy takes the change sealed in a private space (design §7.3):
    /// it sees the role and the first op's collection, blinded, nothing more. Members' devices answer
    /// [`Case::allowed`]; never the other way round (a server refusal is a device refusal).
    pub sealed: bool,
}

/// One op of a case, by collection, record and field names.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum CaseOp {
    /// Creates `rec` with a value for each of `fields`.
    Create {
        /// The collection.
        coll: String,
        /// The record's name.
        rec: String,
        /// The fields given a value.
        fields: Vec<String>,
        /// Whether the record is there already (seeded), so the create writes over it.
        #[serde(default)]
        existing: bool,
    },
    /// Sets one field of `rec`.
    Set {
        /// The collection.
        coll: String,
        /// The record's name.
        rec: String,
        /// The field.
        field: String,
        /// The value (text or an integer); a sample of the field's type when not given.
        #[serde(default)]
        value: Option<CaseValue>,
    },
    /// Adds `delta` (default 1) to a counter field of `rec`.
    Add {
        /// The collection.
        coll: String,
        /// The record's name.
        rec: String,
        /// The field.
        field: String,
        /// What it adds (default 1).
        #[serde(default)]
        delta: Option<i64>,
    },
    /// Deletes `rec`.
    Delete {
        /// The collection.
        coll: String,
        /// The record's name.
        rec: String,
    },
    /// Restores `rec`.
    Restore {
        /// The collection.
        coll: String,
        /// The record's name.
        rec: String,
    },
    /// Appends a chunk `rec` of one item to an append collection.
    Append {
        /// The collection.
        coll: String,
        /// The chunk's name.
        rec: String,
    },
    /// Puts a kv entry.
    KvPut {
        /// The collection.
        coll: String,
        /// The key.
        key: String,
    },
    /// Deletes a kv entry.
    KvDel {
        /// The collection.
        coll: String,
        /// The key.
        key: String,
    },
}

/// A value a case gives.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum CaseValue {
    /// An integer.
    Int(i64),
    /// Text.
    Text(String),
}

impl CaseValue {
    /// As a field value.
    pub fn value(&self) -> Value {
        match self {
            Self::Int(n) => Value::I64(*n),
            Self::Text(t) => Value::Text(t.clone()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSuite {
    schema: String,
    case: Vec<RawCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCase {
    name: String,
    kind: String,
    role: toml::Value,
    ops: Vec<CaseOp>,
    expect: String,
    #[serde(default)]
    sealed: Option<String>,
}

impl Suite {
    /// Reads a suite: its schema, and cases whose roles, collections and fields it has.
    pub fn load(text: &str) -> Result<Self, String> {
        let raw: RawSuite = toml::from_str(text).map_err(|e| e.to_string())?;
        let schema = Schema::from_toml(&raw.schema).map_err(|e| e.to_string())?;
        let mut cases = Vec::new();
        for c in raw.case {
            let role = match &c.role {
                toml::Value::Integer(i) => u16::try_from(*i).ok(),
                toml::Value::String(s) => schema.role_id(s),
                _ => None,
            }
            .ok_or_else(|| format!("{}: no role {}", c.name, c.role))?;
            let allowed = match c.expect.as_str() {
                "ok" => true,
                "forbidden" => false,
                e => return Err(format!("{}: expect ok or forbidden, not {e}", c.name)),
            };
            let sealed = match c.sealed.as_deref() {
                None | Some("ok") => true,
                Some("forbidden") => false,
                Some(e) => return Err(format!("{}: sealed ok or forbidden, not {e}", c.name)),
            };
            if allowed && !sealed {
                return Err(format!("{}: the server can't refuse sealed what devices take", c.name));
            }
            for op in &c.ops {
                op.op(&schema).map_err(|e| format!("{}: {e}", c.name))?;
            }
            cases.push(Case { name: c.name, kind: c.kind, role, ops: c.ops, allowed, sealed });
        }
        Ok(Self { schema_text: raw.schema, schema, cases })
    }

    /// The suite in `conformance/rules.toml`.
    pub fn rules() -> Result<Self, String> {
        Self::load(RULES)
    }
}

/// The id a case's record name stands for: the same in every test.
pub fn record_id(name: &str) -> RecordId {
    let h = Sha256::digest(format!("teisync/conformance/{name}").as_bytes());
    let mut id = [0; 16];
    id.copy_from_slice(&h[..16]);
    RecordId::from_bytes(id)
}

/// A value of type `ty`.
pub fn sample(ty: &FieldType) -> Value {
    match ty {
        FieldType::Bool => Value::Bool(true),
        FieldType::I64 => Value::I64(7),
        FieldType::F64 => Value::F64(1.5),
        FieldType::Bytes => Value::Bytes(vec![1, 2, 3]),
        FieldType::Uuid | FieldType::Ref(_) => Value::Uuid(*record_id("ref").as_bytes()),
        FieldType::List(_) | FieldType::Set(_) => Value::List(vec![]),
        FieldType::Map(_) => Value::Map(BTreeMap::new()),
        _ => Value::Text("x".into()),
    }
}

/// A record of `coll` with a value in every live field but counters, for seeding the records cases change.
pub fn seed(coll: &Collection, name: &str) -> Op {
    let fields = coll
        .fields
        .values()
        .filter(|f| !f.retired && !f.local && f.merge != teisync_merge::MergeKind::Counter)
        .map(|f| (f.tag, sample(&f.ty)))
        .collect();
    Op::Create { coll: coll.id, rec: record_id(name), fields }
}

impl CaseOp {
    /// The collection it writes.
    pub fn collection(&self) -> &str {
        match self {
            Self::Create { coll, .. }
            | Self::Set { coll, .. }
            | Self::Add { coll, .. }
            | Self::Delete { coll, .. }
            | Self::Restore { coll, .. }
            | Self::Append { coll, .. }
            | Self::KvPut { coll, .. }
            | Self::KvDel { coll, .. } => coll,
        }
    }

    /// The record it changes but doesn't create, which a test seeds first.
    pub fn existing(&self) -> Option<&str> {
        match self {
            Self::Set { rec, .. } | Self::Add { rec, .. } | Self::Delete { rec, .. } | Self::Restore { rec, .. } => {
                Some(rec)
            }
            Self::Create { rec, existing: true, .. } => Some(rec),
            _ => None,
        }
    }

    /// The op, with sample values.
    pub fn op(&self, schema: &Schema) -> Result<Op, String> {
        let c = schema.collection(self.collection()).ok_or_else(|| format!("no collection {}", self.collection()))?;
        let field = |name: &str| -> Result<(FieldTag, Value), String> {
            let f = c.fields.get(name).ok_or_else(|| format!("no field {}.{name}", c.name))?;
            Ok((f.tag, sample(&f.ty)))
        };
        Ok(match self {
            Self::Create { rec, fields, .. } => Op::Create {
                coll: c.id,
                rec: record_id(rec),
                fields: fields.iter().map(|f| field(f)).collect::<Result<_, _>>()?,
            },
            Self::Set { rec, field: f, value, .. } => {
                let (tag, sampled) = field(f)?;
                Op::Set {
                    coll: c.id,
                    rec: record_id(rec),
                    tag,
                    value: value.as_ref().map_or(sampled, CaseValue::value),
                }
            }
            Self::Add { rec, field: f, delta, .. } => {
                Op::Add { coll: c.id, rec: record_id(rec), tag: field(f)?.0, delta: delta.unwrap_or(1) }
            }
            Self::Delete { rec, .. } => Op::Delete { coll: c.id, rec: record_id(rec) },
            Self::Restore { rec, .. } => Op::Restore { coll: c.id, rec: record_id(rec) },
            Self::Append { rec, .. } => {
                Op::Append { coll: c.id, rec: record_id(rec), items: vec![Value::I64(1)], series: None }
            }
            Self::KvPut { key, .. } => {
                Op::KvPut { coll: c.id, key: key.as_bytes().to_vec(), value: Value::I64(1), expires_at: None }
            }
            Self::KvDel { key, .. } => Op::KvDel { coll: c.id, key: key.as_bytes().to_vec() },
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The cases read, and the schema's own check gives each its expected answer: the rules both sides call.
    #[test]
    fn the_cases_hold_against_the_schema() {
        let suite = Suite::rules().unwrap();
        assert!(suite.cases.len() >= 20);
        for case in &suite.cases {
            let ops: Vec<Op> = case.ops.iter().map(|o| o.op(&suite.schema).unwrap()).collect();
            let seeded: Vec<RecordId> = case.ops.iter().filter_map(CaseOp::existing).map(record_id).collect();
            let got =
                suite.schema.kind_rules(Some(&case.kind)).permits_all(case.role, &ops, &|_, r| seeded.contains(&r));
            assert_eq!(got.is_ok(), case.allowed, "{}: {got:?}", case.name);
            // What the server sees of it sealed: the role, against the policy's roles for the first op's collection.
            let rules = suite.schema.kind_rules(Some(&case.kind));
            let first = suite.schema.by_id(ops[0].collection()).unwrap().name.as_str();
            let restricted = rules.restricted_collections();
            let listed = restricted.iter().find(|(c, _)| *c == first).map(|(_, r)| r);
            let sealed = rules.writes(case.role) && listed.is_none_or(|r| r.contains(&case.role));
            assert_eq!(sealed, case.sealed, "{}: sealed", case.name);
        }
    }
}
