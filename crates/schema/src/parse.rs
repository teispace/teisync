//! Loading and validating a schema from TOML or JSON.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use teisync_foundation::{CollectionId, ErrorKind, FieldTag};
use teisync_merge::{DeletePolicy, MergeKind};

use crate::model::{Channel, Collection, CollectionKind, Field, FieldType, Load, Privacy, Schema, UploadMode};

/// Why a schema was refused. Every message names the collection and field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SchemaError {
    /// The file isn't valid TOML or JSON, or has unknown keys.
    #[error("schema syntax: {0}")]
    Syntax(String),
    /// A rule is broken.
    #[error("schema: {0}")]
    Invalid(String),
}

impl SchemaError {
    /// The stable error kind.
    pub fn kind(&self) -> ErrorKind {
        ErrorKind::Invalid
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSchema {
    version: u32,
    #[serde(default)]
    collections: BTreeMap<String, RawCollection>,
    #[serde(default)]
    channels: BTreeMap<String, RawChannel>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChannel {
    #[serde(default = "default_channel_bytes")]
    max_bytes: u32,
    #[serde(default = "default_channel_rate")]
    per_second: u32,
    #[serde(default = "default_channel_ttl")]
    ttl_ms: u32,
}

const fn default_channel_bytes() -> u32 {
    1024
}

const fn default_channel_rate() -> u32 {
    5
}

const fn default_channel_ttl() -> u32 {
    30_000
}

/// The most a channel may allow: ephemeral messages are small and short-lived by design.
/// Sealed and framed, a message must stay under the bus's inline limit (4 KiB).
const CHANNEL_MAX_BYTES: u32 = 3 * 1024;
const CHANNEL_MAX_RATE: u32 = 50;
const CHANNEL_MAX_TTL_MS: u32 = 10 * 60 * 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCollection {
    id: u32,
    #[serde(default = "default_kind")]
    kind: String,
    #[serde(default)]
    load: Option<String>,
    #[serde(default)]
    privacy: Option<String>,
    #[serde(default = "default_write")]
    write: String,
    #[serde(default)]
    retention_days: u32,
    #[serde(default)]
    edit_restores: bool,
    #[serde(default)]
    fields: BTreeMap<String, RawField>,
    #[serde(default)]
    indexes: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawField {
    tag: u32,
    #[serde(rename = "type")]
    ty: String,
    #[serde(default)]
    merge: Option<String>,
    #[serde(default)]
    max: Option<u32>,
    #[serde(default)]
    exposed: Option<String>,
    #[serde(default)]
    upload: Option<String>,
    #[serde(default)]
    variants: Vec<String>,
    #[serde(default)]
    retired: bool,
}

fn default_kind() -> String {
    "table".into()
}
fn default_write() -> String {
    "members".into()
}

fn bad(msg: impl Into<String>) -> SchemaError {
    SchemaError::Invalid(msg.into())
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && s.len() <= 48
}

impl Schema {
    /// Loads a schema from TOML.
    pub fn from_toml(text: &str) -> Result<Self, SchemaError> {
        let raw: RawSchema = toml::from_str(text).map_err(|e| SchemaError::Syntax(e.to_string()))?;
        Self::validate(&raw)
    }

    /// Loads a schema from JSON.
    pub fn from_json(text: &str) -> Result<Self, SchemaError> {
        let raw: RawSchema = serde_json::from_str(text).map_err(|e| SchemaError::Syntax(e.to_string()))?;
        Self::validate(&raw)
    }

    fn validate(raw: &RawSchema) -> Result<Self, SchemaError> {
        let mut ids = BTreeSet::new();
        let names: BTreeSet<&str> = raw.collections.keys().map(String::as_str).collect();
        let mut collections = BTreeMap::new();
        for (name, rc) in &raw.collections {
            if !is_ident(name) {
                return Err(bad(format!("collection name `{name}` must be lower_snake_case, 1–48 characters")));
            }
            if rc.id == 0 || !ids.insert(rc.id) {
                return Err(bad(format!("collection `{name}`: id {} is 0 or used twice", rc.id)));
            }
            let kind = match rc.kind.as_str() {
                "table" => CollectionKind::Table,
                "kv" => CollectionKind::Kv,
                "append" => CollectionKind::Append,
                k => return Err(bad(format!("collection `{name}`: unknown kind `{k}` (table, kv, append)"))),
            };
            if kind != CollectionKind::Table && (!rc.fields.is_empty() || !rc.indexes.is_empty()) {
                return Err(bad(format!("collection `{name}`: kv and append collections have no fields or indexes")));
            }
            let load = match rc.load.as_deref() {
                None | Some("instant") => Load::Instant,
                Some("lazy") => Load::Lazy,
                Some("on_demand") => Load::OnDemand,
                Some("pinned") => Load::Pinned,
                Some("cache") => Load::Cache,
                Some(l) => return Err(bad(format!("collection `{name}`: unknown load `{l}`"))),
            };
            let privacy = match rc.privacy.as_deref() {
                None | Some("inherit") => Privacy::Inherit,
                Some("private") => Privacy::Private,
                Some(p) => return Err(bad(format!("collection `{name}`: unknown privacy `{p}`"))),
            };
            let mut tags = BTreeSet::new();
            let mut fields = BTreeMap::new();
            for (fname, rf) in &rc.fields {
                if rf.tag == 0 || !tags.insert(rf.tag) {
                    return Err(bad(format!("field `{name}.{fname}`: tag {} is 0 or used twice", rf.tag)));
                }
                fields.insert(fname.clone(), validate_field(name, fname, rf, &names)?);
            }
            for (iname, cols) in &rc.indexes {
                if !is_ident(iname) || cols.is_empty() {
                    return Err(bad(format!("index `{name}.{iname}`: bad name or no fields")));
                }
                for c in cols {
                    match fields.get(c) {
                        Some(f) if !f.retired => {}
                        _ => return Err(bad(format!("index `{name}.{iname}`: no live field `{c}`"))),
                    }
                }
            }
            collections.insert(
                name.clone(),
                Collection {
                    name: name.clone(),
                    id: CollectionId(rc.id),
                    kind,
                    load,
                    privacy,
                    write: rc.write.clone(),
                    retention_days: rc.retention_days,
                    delete: if rc.edit_restores { DeletePolicy::EditRestores } else { DeletePolicy::DeleteWins },
                    fields,
                    indexes: rc.indexes.clone(),
                },
            );
        }
        let mut channels = BTreeMap::new();
        for (name, rc) in &raw.channels {
            if !is_ident(name) {
                return Err(bad(format!("channel name `{name}` must be lower_snake_case, 1–48 characters")));
            }
            if rc.max_bytes == 0 || rc.max_bytes > CHANNEL_MAX_BYTES {
                return Err(bad(format!("channel `{name}`: max_bytes must be 1–{CHANNEL_MAX_BYTES}")));
            }
            if rc.per_second == 0 || rc.per_second > CHANNEL_MAX_RATE {
                return Err(bad(format!("channel `{name}`: per_second must be 1–{CHANNEL_MAX_RATE}")));
            }
            if rc.ttl_ms == 0 || rc.ttl_ms > CHANNEL_MAX_TTL_MS {
                return Err(bad(format!("channel `{name}`: ttl_ms must be 1–{CHANNEL_MAX_TTL_MS}")));
            }
            channels.insert(
                name.clone(),
                Channel { name: name.clone(), max_bytes: rc.max_bytes, per_second: rc.per_second, ttl_ms: rc.ttl_ms },
            );
        }
        Ok(Schema { version: raw.version, collections, channels })
    }
}

fn validate_field(coll: &str, name: &str, rf: &RawField, colls: &BTreeSet<&str>) -> Result<Field, SchemaError> {
    let at = format!("{coll}.{name}");
    if !is_ident(name) {
        return Err(bad(format!("field `{at}` must be lower_snake_case, 1–48 characters")));
    }
    let ty = parse_type(&rf.ty).ok_or_else(|| bad(format!("field `{at}`: unknown type `{}`", rf.ty)))?;
    if let FieldType::Ref(target) = &ty
        && !colls.contains(target.as_str())
    {
        return Err(bad(format!("field `{at}`: references unknown collection `{target}`")));
    }
    let merge = match rf.merge.as_deref() {
        None => default_merge(&ty),
        Some(m) => parse_merge(m).ok_or_else(|| bad(format!("field `{at}`: unknown merge `{m}`")))?,
    };
    if !merge_fits(merge, &ty) {
        return Err(bad(format!("field `{at}`: merge `{merge:?}` doesn't fit type `{}`", rf.ty)));
    }
    let upload = match (&ty, rf.upload.as_deref()) {
        (FieldType::Blob, u) => Some(match u {
            None | Some("sealed") => UploadMode::Sealed,
            Some("inline") => UploadMode::Inline,
            Some("direct") => UploadMode::Direct,
            Some("sealed_cdc") => UploadMode::SealedCdc,
            Some("external") => UploadMode::External,
            Some(u) => return Err(bad(format!("field `{at}`: unknown upload `{u}`"))),
        }),
        (_, None) => None,
        (_, Some(_)) => return Err(bad(format!("field `{at}`: only blob fields have `upload`"))),
    };
    Ok(Field {
        name: name.to_owned(),
        tag: FieldTag(rf.tag),
        ty,
        merge,
        max: rf.max,
        exposed: rf.exposed.clone(),
        upload,
        variants: rf.variants.clone(),
        retired: rf.retired,
    })
}

/// Parses `text`, `set<text>`, `ref<notebook>`, `list<map<i64>>`…
fn parse_type(s: &str) -> Option<FieldType> {
    let s = s.trim();
    if let Some((outer, rest)) = s.split_once('<') {
        let inner = rest.strip_suffix('>')?;
        return Some(match outer {
            "ref" => {
                if !is_ident(inner) {
                    return None;
                }
                FieldType::Ref(inner.to_owned())
            }
            "list" => FieldType::List(Box::new(parse_type(inner)?)),
            "set" => FieldType::Set(Box::new(parse_type(inner)?)),
            "map" => FieldType::Map(Box::new(parse_type(inner)?)),
            _ => return None,
        });
    }
    Some(match s {
        "bool" => FieldType::Bool,
        "i64" => FieldType::I64,
        "f64" => FieldType::F64,
        "text" => FieldType::Text,
        "bytes" => FieldType::Bytes,
        "uuid" => FieldType::Uuid,
        "blob" => FieldType::Blob,
        "any" => FieldType::Any,
        _ => return None,
    })
}

fn parse_merge(s: &str) -> Option<MergeKind> {
    Some(match s {
        "lww" => MergeKind::Lww,
        "max" => MergeKind::Max,
        "min" => MergeKind::Min,
        "counter" => MergeKind::Counter,
        "set" => MergeKind::Set,
        "map" => MergeKind::Map,
        "order" => MergeKind::Order,
        "ref" => MergeKind::Ref,
        "immutable" => MergeKind::Immutable,
        "review" => MergeKind::Review,
        _ => return None,
    })
}

fn default_merge(ty: &FieldType) -> MergeKind {
    match ty {
        FieldType::Set(_) => MergeKind::Set,
        FieldType::Map(_) => MergeKind::Map,
        FieldType::Ref(_) => MergeKind::Ref,
        _ => MergeKind::Lww,
    }
}

fn merge_fits(m: MergeKind, ty: &FieldType) -> bool {
    match m {
        MergeKind::Counter => *ty == FieldType::I64,
        MergeKind::Set => matches!(ty, FieldType::Set(_)),
        MergeKind::Map => matches!(ty, FieldType::Map(_)),
        MergeKind::Ref => matches!(ty, FieldType::Ref(_)),
        MergeKind::Max | MergeKind::Min | MergeKind::Order => {
            matches!(ty, FieldType::I64 | FieldType::F64 | FieldType::Text | FieldType::Bytes)
        }
        _ => !matches!(ty, FieldType::Set(_) | FieldType::Map(_)),
    }
}

#[cfg(test)]
#[allow(clippy::needless_raw_string_hashes)]
mod tests {
    use super::*;

    const NOTES: &str = r#"
version = 3
[collections.notebook]
id = 1
[collections.notebook.fields]
name = { tag = 1, type = "text", max = 80 }
last_opened = { tag = 2, type = "i64", merge = "max" }

[collections.note]
id = 12
load = "lazy"
edit_restores = true
[collections.note.fields]
title    = { tag = 1, type = "text", merge = "review" }
likes    = { tag = 2, type = "i64", merge = "counter" }
tags     = { tag = 4, type = "set<text>" }
notebook = { tag = 5, type = "ref<notebook>" }
created  = { tag = 6, type = "i64", merge = "immutable", exposed = "day_bucket" }
file     = { tag = 7, type = "blob", upload = "sealed_cdc", variants = ["thumb_256"] }
old      = { tag = 3, type = "text", retired = true }
[collections.note.indexes]
by_notebook = ["notebook", "created"]

[collections.prefs]
id = 13
kind = "kv"
"#;

    #[test]
    fn loads_and_defaults() {
        let s = Schema::from_toml(NOTES).unwrap();
        let note = s.collection("note").unwrap();
        assert_eq!(note.load, Load::Lazy);
        assert_eq!(note.delete, DeletePolicy::EditRestores);
        assert_eq!(note.fields["tags"].merge, MergeKind::Set);
        assert_eq!(note.fields["notebook"].ty, FieldType::Ref("notebook".into()));
        assert_eq!(note.fields["file"].upload, Some(UploadMode::SealedCdc));
        assert_eq!(note.merge_kind(FieldTag(2)), Some(MergeKind::Counter));
        assert_eq!(note.live_fields().len(), 6);
        assert_eq!(s.by_id(CollectionId(13)).unwrap().kind, CollectionKind::Kv);
    }

    #[test]
    fn json_matches_toml() {
        let json = r#"{"version":1,"collections":{"note":{"id":1,"fields":{"body":{"tag":1,"type":"text"}}}}}"#;
        assert_eq!(Schema::from_json(json).unwrap().collection("note").unwrap().fields.len(), 1);
    }

    #[test]
    fn refuses_broken_rules() {
        let cases = [
            (
                r#"version=1
[collections.a]
id=1
[collections.b]
id=1"#,
                "used twice",
            ),
            (
                r#"version=1
[collections.a]
id=1
fields={x={tag=1,type="text"},y={tag=1,type="i64"}}"#,
                "used twice",
            ),
            (
                r#"version=1
[collections.a]
id=1
fields={x={tag=1,type="text",merge="counter"}}"#,
                "doesn't fit",
            ),
            (
                r#"version=1
[collections.a]
id=1
fields={x={tag=1,type="ref<nope>"}}"#,
                "unknown collection",
            ),
            (
                r#"version=1
[collections.a]
id=1
fields={x={tag=1,type="text"}}
indexes={i=["y"]}"#,
                "no live field",
            ),
            (
                r#"version=1
[collections.a]
id=1
kind="kv"
fields={x={tag=1,type="text"}}"#,
                "no fields",
            ),
            (
                r#"version=1
[collections.A]
id=1"#,
                "lower_snake_case",
            ),
            (
                r#"version=1
[collections.a]
id=1
colour="red""#,
                "unknown field",
            ),
        ];
        for (text, want) in cases {
            let err = Schema::from_toml(text).unwrap_err().to_string();
            assert!(err.contains(want), "{err} should mention {want}");
        }
    }

    #[test]
    fn channels_are_declared_with_limits() {
        let s = Schema::from_toml(
            "version = 1\n[channels.location]\nmax_bytes = 256\nper_second = 2\nttl_ms = 60000\n[channels.typing]\n",
        )
        .unwrap();
        let loc = &s.channels["location"];
        assert_eq!((loc.max_bytes, loc.per_second, loc.ttl_ms), (256, 2, 60_000));
        let typing = &s.channels["typing"];
        assert_eq!((typing.max_bytes, typing.per_second, typing.ttl_ms), (1024, 5, 30_000), "defaults");
        for bad in [
            "version = 1\n[channels.Big]\n",
            "version = 1\n[channels.x]\nmax_bytes = 0\n",
            "version = 1\n[channels.x]\nmax_bytes = 99999\n",
            "version = 1\n[channels.x]\nper_second = 500\n",
            "version = 1\n[channels.x]\nttl_ms = 0\n",
            "version = 1\n[channels.x]\nretain = true\n",
        ] {
            assert!(Schema::from_toml(bad).is_err(), "{bad}");
        }
    }
}
