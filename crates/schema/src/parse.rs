//! Loading and validating a schema from TOML or JSON.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use teisync_foundation::{CollectionId, ErrorKind, FieldTag};
use teisync_merge::{DeletePolicy, MergeKind};

use teisync_foundation::Value;

use crate::cel::Program;
use crate::model::{
    Channel, Collection, CollectionKind, Field, FieldType, KvLog, Load, OnDelete, Privacy, Schema, SeriesParent,
    UploadMode, VariantFormat, VariantSpec,
};
use crate::permits::{BUILT_IN_ROLES, FIRST_APP_ROLE, FieldGroup, Permits, Rule};
use crate::protect::{self, FieldClass, ServerEncrypt};
use crate::rules::{
    DEFAULT_WRITE_ROLES, Filter, Key, KeyFrom, MembershipSource, Since, SpaceKind, Stream, SyncMode, Test, Who,
};
use crate::visibility::{Declared, MAX_ROLE_LISTS, Visibility, Visible};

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
    #[serde(default)]
    streams: BTreeMap<String, RawStream>,
    #[serde(default)]
    spaces: BTreeMap<String, RawSpace>,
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
/// The longest `ttl_ms` of a kv collection that keeps only its latest entries: ten years.
const KV_MAX_TTL_MS: u64 = 3650 * 24 * 60 * 60 * 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCollection {
    id: u32,
    #[serde(default = "default_kind")]
    kind: String,
    #[serde(default)]
    load: Option<RawLoad>,
    #[serde(default)]
    privacy: Option<String>,
    #[serde(default = "default_write")]
    write: String,
    #[serde(default)]
    retention_days: u32,
    #[serde(default)]
    history_days: u32,
    #[serde(default)]
    edit_restores: bool,
    #[serde(default)]
    fields: BTreeMap<String, RawField>,
    #[serde(default)]
    indexes: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    fts: Vec<String>,
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    on_delete: Option<String>,
    #[serde(default)]
    log: Option<String>,
    #[serde(default)]
    ttl_ms: u64,
    #[serde(default = "default_sync")]
    sync: bool,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    access: Option<RawAccess>,
    #[serde(default)]
    signed: bool,
}

/// A collection's create, update and delete table (design §14.1 Rules, [`crate::permits`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAccess {
    #[serde(default)]
    read: Option<Vec<RoleRef>>,
    #[serde(default)]
    create: Option<Vec<RoleRef>>,
    #[serde(default)]
    update: Option<Vec<RoleRef>>,
    #[serde(default)]
    delete: Option<Vec<RoleRef>>,
    #[serde(default)]
    create_if: Option<String>,
    #[serde(default)]
    update_if: Option<String>,
    #[serde(default)]
    delete_if: Option<String>,
    #[serde(default)]
    groups: BTreeMap<String, RawGroup>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroup {
    fields: Vec<String>,
    #[serde(default)]
    read: Option<Vec<RoleRef>>,
    #[serde(default)]
    create: Option<Vec<RoleRef>>,
    #[serde(default)]
    update: Option<Vec<RoleRef>>,
    #[serde(default)]
    create_if: Option<String>,
    #[serde(default)]
    update_if: Option<String>,
}

/// A role as a table names it: its id, or its name.
#[derive(Deserialize, Clone)]
#[serde(untagged)]
enum RoleRef {
    Id(u16),
    Name(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)] // each is its own schema key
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
    variants: RawVariants,
    #[serde(default)]
    max_bytes: Option<u64>,
    #[serde(default)]
    types: Vec<String>,
    #[serde(default)]
    retain: Option<String>,
    #[serde(default)]
    retired: bool,
    #[serde(default)]
    franking: bool,
    #[serde(default)]
    class: Option<FieldClass>,
    #[serde(default)]
    server_encrypt: Option<ServerEncrypt>,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    local: bool,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    deprecated: Option<RawDeprecated>,
    #[serde(default)]
    merge_group: Option<String>,
    #[serde(default)]
    strict: bool,
    #[serde(default)]
    signature: bool,
    #[serde(default)]
    resettable: bool,
}

/// A blob field's `variants`: names only (`["thumb_256"]`, made by something else), or how the device makes each
/// (`{ thumb = { max = 256, format = "webp" } }`).
#[derive(Deserialize)]
#[serde(untagged)]
enum RawVariants {
    Names(Vec<String>),
    Specs(BTreeMap<String, RawVariantSpec>),
}

impl Default for RawVariants {
    fn default() -> Self {
        Self::Names(Vec::new())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVariantSpec {
    max: u32,
    #[serde(default)]
    format: Option<String>,
}

/// A variant's name, as object keys take it: 1–64 of `a-z 0-9 - _ .`, not starting with `.`.
fn variant_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
}

/// The names and specs of a field's `variants`.
fn variants_of(at: &str, rv: &RawVariants) -> Result<(Vec<String>, BTreeMap<String, VariantSpec>), SchemaError> {
    match rv {
        RawVariants::Names(names) => Ok((names.clone(), BTreeMap::new())),
        RawVariants::Specs(specs) => {
            let mut out = BTreeMap::new();
            for (name, s) in specs {
                if !variant_name(name) {
                    return Err(bad(format!("field `{at}`: variant `{name}` must be 1–64 of a-z, 0-9, -, _ and .")));
                }
                if !(16..=4096).contains(&s.max) {
                    return Err(bad(format!("field `{at}`: variant `{name}`: max must be 16–4096 pixels")));
                }
                let format = match s.format.as_deref() {
                    None | Some("jpeg") => VariantFormat::Jpeg,
                    Some("png") => VariantFormat::Png,
                    Some("webp") => VariantFormat::Webp,
                    Some(f) => return Err(bad(format!("field `{at}`: variant `{name}`: unknown format `{f}`"))),
                };
                out.insert(name.clone(), VariantSpec { max: s.max, format });
            }
            Ok((out.keys().cloned().collect(), out))
        }
    }
}

/// `deprecated = true`, or the reason.
#[derive(Deserialize)]
#[serde(untagged)]
enum RawDeprecated {
    Flag(bool),
    Why(String),
}

fn default_sync() -> bool {
    true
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

/// At most one live franking field, and only in a table collection.
/// The longest a device keeps a record's history: 10 years.
pub const MAX_HISTORY_DAYS: u32 = 3650;

/// The most history entries a device keeps for one record; older ones go first.
pub const HISTORY_PER_RECORD: u32 = 100;

/// History is for table collections, and at most [`MAX_HISTORY_DAYS`].
fn check_history(name: &str, kind: CollectionKind, days: u32) -> Result<(), SchemaError> {
    if days > 0 && kind != CollectionKind::Table {
        return Err(bad(format!("collection `{name}`: history_days is for table collections")));
    }
    if days > MAX_HISTORY_DAYS {
        return Err(bad(format!("collection `{name}`: history_days is at most {MAX_HISTORY_DAYS}")));
    }
    Ok(())
}

fn check_franking(name: &str, kind: CollectionKind, fields: &BTreeMap<String, Field>) -> Result<(), SchemaError> {
    if fields.values().filter(|f| f.franking && !f.retired).count() > 1 {
        return Err(bad(format!("collection `{name}`: at most one live franking field")));
    }
    if kind != CollectionKind::Table && fields.values().any(|f| f.franking) {
        return Err(bad(format!("collection `{name}`: only table collections have a franking field")));
    }
    Ok(())
}

/// A `signed = true` collection (design §7.8) is a table with one live signature field, read by whoever reads the
/// record; a live signature field is only in one.
fn check_signed(
    name: &str,
    signed: bool,
    kind: CollectionKind,
    fields: &BTreeMap<String, Field>,
) -> Result<(), SchemaError> {
    let live: Vec<&Field> = fields.values().filter(|f| f.signature && !f.retired).collect();
    if !signed {
        // A collection that stopped signing keeps its retired signature field (tags are never reused).
        if !live.is_empty() {
            return Err(bad(format!("collection `{name}`: a live signature field is for `signed = true` collections")));
        }
        return Ok(());
    }
    if kind != CollectionKind::Table {
        return Err(bad(format!("collection `{name}`: only table collections are `signed`")));
    }
    match live.as_slice() {
        [f] if f.visibility.is_restricted() => Err(bad(format!(
            "collection `{name}`: its signature field `{}` is read by everyone who reads the record",
            f.name
        ))),
        [_] => Ok(()),
        _ => Err(bad(format!(
            "collection `{name}`: `signed = true` needs one live field with `signature = true` (type `bytes`)"
        ))),
    }
}

/// The field a collection's `subject` names: a live one.
fn subject_of(
    coll: &str,
    rc: &RawCollection,
    fields: &BTreeMap<String, Field>,
) -> Result<Option<FieldTag>, SchemaError> {
    let Some(name) = &rc.subject else { return Ok(None) };
    match fields.get(name) {
        Some(f) if !f.retired => Ok(Some(f.tag)),
        _ => Err(bad(format!("collection `{coll}`: subject: no live field `{name}`"))),
    }
}

/// The fields full-text search reads (`fts`, design §14.2 B6): live text fields (or lists and sets of text) of a
/// table collection, each named once by its name.
fn fts_of(
    coll: &str,
    rc: &RawCollection,
    kind: CollectionKind,
    fields: &BTreeMap<String, Field>,
) -> Result<Vec<String>, SchemaError> {
    if rc.fts.is_empty() {
        return Ok(Vec::new());
    }
    if kind != CollectionKind::Table {
        return Err(bad(format!("collection `{coll}`: only table collections have fts")));
    }
    let mut seen = BTreeSet::new();
    for name in &rc.fts {
        if !seen.insert(name.as_str()) {
            return Err(bad(format!("collection `{coll}`: fts names `{name}` twice")));
        }
        match fields.get(name) {
            Some(f) if !f.retired && f.ty.is_text_like() => {}
            Some(f) if !f.retired => {
                return Err(bad(format!(
                    "collection `{coll}`: fts field `{name}` must be text, list<text> or set<text>"
                )));
            }
            _ => return Err(bad(format!("collection `{coll}`: fts: no live field `{name}`"))),
        }
    }
    Ok(rc.fts.clone())
}

/// What a kv collection's log keeps (`log`, `ttl_ms`, design §5): only kv collections have one, and only one that
/// keeps its latest entries has a TTL.
fn kv_log(name: &str, rc: &RawCollection, kind: CollectionKind) -> Result<KvLog, SchemaError> {
    if rc.ttl_ms > KV_MAX_TTL_MS {
        return Err(bad(format!("collection `{name}`: ttl_ms must be at most {KV_MAX_TTL_MS} (ten years)")));
    }
    match rc.log.as_deref() {
        Some(_) if kind != CollectionKind::Kv => {
            Err(bad(format!("collection `{name}`: only kv collections have a log")))
        }
        None | Some("history") if rc.ttl_ms > 0 => {
            Err(bad(format!("collection `{name}`: ttl_ms needs log = \"latest\"")))
        }
        None | Some("history") => Ok(KvLog::History),
        Some("latest") => Ok(KvLog::Latest { ttl_ms: (rc.ttl_ms > 0).then_some(rc.ttl_ms) }),
        Some(l) => Err(bad(format!("collection `{name}`: unknown log `{l}` (history, latest)"))),
    }
}

/// An append collection's parent (`parent`, `on_delete`): a table collection of the same schema.
fn series_parent(
    raw: &RawSchema,
    name: &str,
    rc: &RawCollection,
    kind: CollectionKind,
) -> Result<Option<SeriesParent>, SchemaError> {
    Ok(match (&rc.parent, rc.on_delete.as_deref()) {
        (None, None) => None,
        (None, Some(_)) => return Err(bad(format!("collection `{name}`: on_delete needs a parent"))),
        (Some(_), _) if kind != CollectionKind::Append => {
            return Err(bad(format!("collection `{name}`: only append collections have a parent")));
        }
        (Some(p), on_delete) => {
            match raw.collections.get(p) {
                Some(pc) if pc.kind == "table" && pc.sync != rc.sync => {
                    return Err(bad(format!("collection `{name}`: syncs or not like its parent `{p}`")));
                }
                Some(pc) if pc.kind == "table" => {}
                _ => return Err(bad(format!("collection `{name}`: parent `{p}` is not a table collection"))),
            }
            let on_delete = match on_delete {
                None | Some("cascade") => OnDelete::Cascade,
                Some("keep") => OnDelete::Keep,
                Some(o) => {
                    return Err(bad(format!("collection `{name}`: unknown on_delete `{o}` (cascade, keep)")));
                }
            };
            Some(SeriesParent { collection: p.clone(), on_delete })
        }
    })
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

    #[allow(clippy::too_many_lines)] // one pass over the declarations, in order
    fn validate(raw: &RawSchema) -> Result<Self, SchemaError> {
        let spaces = validate_spaces(&raw.spaces)?;
        if let Some(k) = spaces.values().find(|k| k.min_rules > raw.version) {
            return Err(bad(format!(
                "space kind `{}`: min_rules {} is above the schema's version {}",
                k.name, k.min_rules, raw.version
            )));
        }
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
            check_franking(name, kind, &fields).and_then(|()| check_aliases(name, &fields))?;
            let mut visibility = resolve_visibility(name, rc, &mut fields)?;
            let permits = permits_of(name, rc, &spaces, &mut visibility, &mut fields)?;
            check_merge_groups(name, &fields, &permits)?;
            check_signed(name, rc.signed, kind, &fields)?;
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
            let subject = subject_of(name, rc, &fields)?;
            let fts = fts_of(name, rc, kind, &fields)?;
            let load = load_of(name, rc, kind, &fields)?;
            check_history(name, kind, rc.history_days)?;
            let collection = Collection {
                name: name.clone(),
                id: CollectionId(rc.id),
                kind,
                load,
                privacy,
                visibility,
                permits,
                write: rc.write.clone(),
                retention_days: rc.retention_days,
                delete: if rc.edit_restores { DeletePolicy::EditRestores } else { DeletePolicy::DeleteWins },
                fields,
                indexes: rc.indexes.clone(),
                fts,
                parent: series_parent(raw, name, rc, kind)?,
                log: kv_log(name, rc, kind)?,
                sync: rc.sync,
                subject,
                history_days: rc.history_days,
                signed: rc.signed,
            };
            protect::check(&collection)?;
            collections.insert(name.clone(), collection);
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
        let mut streams = BTreeMap::new();
        for (name, rs) in &raw.streams {
            streams.insert(name.clone(), validate_stream(name, rs, &collections)?);
        }
        let visible = visible_streams(&collections)?;
        Ok(Schema { version: raw.version, collections, channels, streams, spaces, visible })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSpace {
    #[serde(default)]
    sync: Option<String>,
    #[serde(default)]
    write_roles: Option<Vec<RoleRef>>,
    #[serde(default)]
    members: Option<String>,
    #[serde(default)]
    roles: BTreeMap<String, u16>,
    #[serde(default)]
    min_rules: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStream {
    collection: String,
    #[serde(default)]
    kinds: Vec<String>,
    #[serde(default, rename = "where")]
    filters: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    by: BTreeMap<String, String>,
    #[serde(default)]
    since: Option<RawSince>,
    #[serde(default)]
    who: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSince {
    field: String,
    days: u32,
}

/// A collection's `load`: a name, or a table that loads by recency.
#[derive(Deserialize)]
#[serde(untagged)]
enum RawLoad {
    Name(String),
    Recent(RawRecent),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecent {
    instant_within: String,
    by: String,
    #[serde(default, rename = "else")]
    otherwise: Option<String>,
}

/// A collection's `load` (design §5, §6.3).
fn load_of(
    name: &str,
    rc: &RawCollection,
    kind: CollectionKind,
    fields: &BTreeMap<String, Field>,
) -> Result<Load, SchemaError> {
    let r = match &rc.load {
        None => return Ok(Load::Instant),
        Some(RawLoad::Name(l)) => {
            return match l.as_str() {
                "instant" => Ok(Load::Instant),
                "lazy" => Ok(Load::Lazy),
                "on_demand" => Ok(Load::OnDemand),
                "pinned" => Ok(Load::Pinned),
                "cache" => Ok(Load::Cache),
                l => Err(bad(format!("collection `{name}`: unknown load `{l}`"))),
            };
        }
        Some(RawLoad::Recent(r)) => r,
    };
    let at = |why: String| bad(format!("collection `{name}`: load: {why}"));
    if kind != CollectionKind::Table {
        return Err(at("only table collections load by recency".into()));
    }
    if !rc.sync {
        return Err(at("a collection that stays on devices (sync = false) has nothing to fetch again".into()));
    }
    if let Some(o) = r.otherwise.as_deref().filter(|o| *o != "lazy") {
        return Err(at(format!("else = `{o}`: older records are fetched when opened (`lazy`)")));
    }
    let within_ms = crate::files::parse_retain(&r.instant_within).filter(|ms| *ms >= 86_400_000).ok_or_else(|| {
        at(format!("instant_within is a whole number of hours or days, from 1 day (`30d`), not `{}`", r.instant_within))
    })?;
    let by = match fields.get(&r.by) {
        Some(f) if f.retired || f.local => return Err(at(format!("by: `{}` is retired or local", r.by))),
        Some(f) if f.ty == FieldType::I64 => f.tag,
        Some(_) => return Err(at(format!("by: `{}` must be i64 (Unix milliseconds)", r.by))),
        None => return Err(at(format!("by: no field `{}`", r.by))),
    };
    Ok(Load::Recent { within_ms, by })
}

/// The most filters and keys a stream may have.
const STREAM_MAX_PARTS: usize = 8;

fn validate_spaces(raw: &BTreeMap<String, RawSpace>) -> Result<BTreeMap<String, SpaceKind>, SchemaError> {
    // A role name means one id in every kind that declares it, and an id has one name.
    let mut by_name: BTreeMap<&str, (u16, &str)> = BTreeMap::new();
    let mut by_id: BTreeMap<u16, (&str, &str)> = BTreeMap::new();
    for (kind, rs) in raw {
        for (role, id) in &rs.roles {
            let at = format!("space kind `{kind}`: role `{role}`");
            if !is_ident(role) || BUILT_IN_ROLES.iter().any(|(n, _)| n == role) {
                return Err(bad(format!("{at}: a lower_snake_case name other than admin, writer and reader")));
            }
            if *id < FIRST_APP_ROLE {
                return Err(bad(format!("{at}: ids 1-3 are admin, writer and reader; the app's start at 4")));
            }
            if let Some((other, k)) = by_name.insert(role, (*id, kind)).filter(|(other, _)| other != id) {
                return Err(bad(format!("{at} is {other} in space kind `{k}`: a role has one id everywhere")));
            }
            if let Some((other, k)) = by_id.insert(*id, (role, kind)).filter(|(other, _)| other != role) {
                return Err(bad(format!("{at}: id {id} is `{other}` in space kind `{k}`: an id has one name")));
            }
        }
    }
    let mut out = BTreeMap::new();
    for (name, rs) in raw {
        if !is_ident(name) {
            return Err(bad(format!("space kind `{name}` must be lower_snake_case, 1–48 characters")));
        }
        let sync = match rs.sync.as_deref() {
            None | Some("full") => SyncMode::Full,
            Some("rules") => SyncMode::Rules,
            Some(m) => return Err(bad(format!("space kind `{name}`: unknown sync `{m}` (full, rules)"))),
        };
        let write_roles = match &rs.write_roles {
            None => DEFAULT_WRITE_ROLES.to_vec(),
            Some(r) if r.is_empty() => {
                return Err(bad(format!("space kind `{name}`: write_roles needs at least one role")));
            }
            Some(r) => {
                let own = |n: &str| {
                    BUILT_IN_ROLES.iter().find(|(b, _)| *b == n).map(|(_, id)| *id).or(rs.roles.get(n).copied())
                };
                let mut ids = BTreeSet::new();
                for role in r {
                    let id = match role {
                        RoleRef::Id(id) => *id,
                        RoleRef::Name(n) => own(n).ok_or_else(|| {
                            bad(format!("space kind `{name}`: write_roles: `{n}` is no role of this kind"))
                        })?,
                    };
                    // With a role table, ids are the kind's roles; without one, any id (as before tables).
                    if !rs.roles.is_empty() && id >= FIRST_APP_ROLE && !rs.roles.values().any(|r| *r == id) {
                        return Err(bad(format!("space kind `{name}`: write_roles: {id} is no role of this kind")));
                    }
                    ids.insert(id);
                }
                ids.into_iter().collect()
            }
        };
        let members = match rs.members.as_deref() {
            None | Some("members") => MembershipSource::Members,
            Some("external") => MembershipSource::External,
            Some(m) => return Err(bad(format!("space kind `{name}`: unknown members `{m}` (members, external)"))),
        };
        let roles = rs.roles.clone();
        let min_rules = rs.min_rules;
        out.insert(name.clone(), SpaceKind { name: name.clone(), sync, write_roles, members, roles, min_rules });
    }
    Ok(out)
}

/// A collection's `access` table, its role names resolved, checked against its fields and the space kinds; its
/// `read` lists become the collection's and fields' `visibility`.
fn permits_of(
    coll: &str,
    rc: &RawCollection,
    spaces: &BTreeMap<String, SpaceKind>,
    visibility: &mut Visibility,
    fields: &mut BTreeMap<String, Field>,
) -> Result<Permits, SchemaError> {
    let Some(ra) = &rc.access else { return Ok(Permits::default()) };
    let at = |m: String| bad(format!("collection `{coll}`: access: {m}"));
    // Every role that writes some kind: a list naming another can never be met.
    let writers: BTreeSet<u16> =
        DEFAULT_WRITE_ROLES.iter().chain(spaces.values().flat_map(|k| k.write_roles.iter())).copied().collect();
    let resolve = |list: &[RoleRef]| -> Result<Vec<u16>, SchemaError> {
        let mut ids = BTreeSet::new();
        for r in list {
            let id = match r {
                RoleRef::Id(id) => *id,
                RoleRef::Name(n) => BUILT_IN_ROLES
                    .iter()
                    .find(|(b, _)| b == n)
                    .map(|(_, id)| *id)
                    .or_else(|| spaces.values().find_map(|k| k.roles.get(n).copied()))
                    .ok_or_else(|| at(format!("no space kind declares role `{n}`")))?,
            };
            ids.insert(id);
        }
        Ok(ids.into_iter().collect())
    };
    let writing = |list: Option<&Vec<RoleRef>>| -> Result<Option<Vec<u16>>, SchemaError> {
        let Some(list) = list else { return Ok(None) };
        let ids = resolve(list)?;
        if let Some(r) = ids.iter().find(|r| !writers.contains(r)) {
            return Err(at(format!("role {r} writes no space kind (write_roles)")));
        }
        Ok(Some(ids))
    };
    let read = |list: &[RoleRef], what: &str, now: &Visibility| -> Result<Visibility, SchemaError> {
        if now.is_restricted() {
            return Err(at(format!("{what} has visibility too: say who reads it once")));
        }
        let ids = resolve(list)?;
        if ids.is_empty() {
            return Err(at(format!("{what}: read needs at least one role")));
        }
        Ok(Visibility::Roles(ids))
    };
    let rule = |source: Option<&str>, what: &str| -> Result<Option<Rule>, SchemaError> {
        source
            .map(|src| {
                let program = Program::compile(src).map_err(|e| at(format!("{what}: {e}")))?;
                Ok(Rule { source: src.to_string(), program })
            })
            .transpose()
    };
    if let Some(r) = &ra.read {
        *visibility = read(r, "the collection", visibility)?;
    }
    // An edit brings a deleted record back there, so whoever may edit may restore: a delete list can't hold.
    if rc.edit_restores && (ra.delete.is_some() || ra.delete_if.is_some()) {
        return Err(at("edit_restores lets any edit restore a record: no delete list or delete_if there".into()));
    }
    let kind = rc.kind.as_str();
    if kind != "table" && !ra.groups.is_empty() {
        return Err(at("only table collections have field groups".into()));
    }
    let mut groups = BTreeMap::new();
    let mut grouped = BTreeSet::new();
    for (gname, rg) in &ra.groups {
        if !is_ident(gname) {
            return Err(at(format!("group `{gname}` must be lower_snake_case, 1–48 characters")));
        }
        if rg.fields.is_empty() {
            return Err(at(format!("group `{gname}` has no fields")));
        }
        let mut tags = BTreeSet::new();
        for f in &rg.fields {
            let field = fields.get(f).filter(|x| !x.retired && !x.local);
            let Some(field) = field else { return Err(at(format!("group `{gname}`: no live synced field `{f}`"))) };
            if !grouped.insert(f.clone()) {
                return Err(at(format!("field `{f}` is in two groups")));
            }
            tags.insert(field.tag);
        }
        if let Some(r) = &rg.read {
            for f in &rg.fields {
                if let Some(field) = fields.get_mut(f) {
                    field.visibility = read(r, &format!("field `{f}`"), &field.visibility)?;
                }
            }
        }
        let group = FieldGroup {
            fields: tags,
            create: writing(rg.create.as_ref())?,
            update: writing(rg.update.as_ref())?,
            create_if: rule(rg.create_if.as_deref(), &format!("group `{gname}`: create_if"))?,
            update_if: rule(rg.update_if.as_deref(), &format!("group `{gname}`: update_if"))?,
        };
        groups.insert(gname.clone(), group);
    }
    Ok(Permits {
        create: writing(ra.create.as_ref())?,
        update: writing(ra.update.as_ref())?,
        delete: writing(ra.delete.as_ref())?,
        create_if: rule(ra.create_if.as_deref(), "create_if")?,
        update_if: rule(ra.update_if.as_deref(), "update_if")?,
        delete_if: rule(ra.delete_if.as_deref(), "delete_if")?,
        groups,
    })
}

fn validate_stream(
    name: &str,
    rs: &RawStream,
    collections: &BTreeMap<String, Collection>,
) -> Result<Stream, SchemaError> {
    let at = |m: String| bad(format!("stream `{name}`: {m}"));
    if !is_ident(name) {
        return Err(bad(format!("stream name `{name}` must be lower_snake_case, 1–48 characters")));
    }
    let coll = collections.get(&rs.collection).ok_or_else(|| at(format!("unknown collection `{}`", rs.collection)))?;
    if coll.kind != CollectionKind::Table {
        return Err(at(format!("collection `{}` isn't a table", coll.name)));
    }
    if coll.privacy == Privacy::Private {
        return Err(at(format!("collection `{}` is private: the server can't read it to select", coll.name)));
    }
    for k in &rs.kinds {
        if !is_ident(k) {
            return Err(at(format!("kind `{k}` must be lower_snake_case")));
        }
    }
    if rs.filters.len() > STREAM_MAX_PARTS || rs.by.len() > STREAM_MAX_PARTS {
        return Err(at(format!("at most {STREAM_MAX_PARTS} filters and {STREAM_MAX_PARTS} keys")));
    }
    let field = |f: &str| stream_field(coll, f).map_err(&at);
    let mut filters = Vec::new();
    for (fname, spec) in &rs.filters {
        let f = field(fname)?;
        if !scalar(&f.ty) {
            return Err(at(format!("field `{fname}` can't be filtered (only bool, i64, f64, text, uuid and ref)")));
        }
        let value = |v: &serde_json::Value| {
            json_value(v, &f.ty).ok_or_else(|| at(format!("value {v} doesn't fit field `{fname}`")))
        };
        match spec {
            serde_json::Value::Array(vs) => {
                if vs.is_empty() || vs.len() > 64 {
                    return Err(at(format!("field `{fname}`: a list of 1–64 values")));
                }
                filters.push(Filter { tag: f.tag, test: Test::In(vs.iter().map(value).collect::<Result<_, _>>()?) });
            }
            serde_json::Value::Object(ops) => {
                if ops.is_empty() {
                    return Err(at(format!("field `{fname}`: an empty test")));
                }
                for (op, v) in ops {
                    let v = value(v)?;
                    let test = match op.as_str() {
                        "eq" => Test::Eq(v),
                        "ne" => Test::Ne(v),
                        "lt" => Test::Lt(v),
                        "le" => Test::Le(v),
                        "gt" => Test::Gt(v),
                        "ge" => Test::Ge(v),
                        o => return Err(at(format!("field `{fname}`: unknown test `{o}` (eq, ne, lt, le, gt, ge)"))),
                    };
                    filters.push(Filter { tag: f.tag, test });
                }
            }
            v => filters.push(Filter { tag: f.tag, test: Test::Eq(value(v)?) }),
        }
    }
    let mut keys = Vec::new();
    for (fname, from) in &rs.by {
        let f = field(fname)?;
        let ty = match &f.ty {
            FieldType::Set(t) | FieldType::List(t) => (**t).clone(),
            t => t.clone(),
        };
        if !matches!(
            ty,
            FieldType::Bool | FieldType::I64 | FieldType::Text | FieldType::Uuid | FieldType::Ref(_) | FieldType::Bytes
        ) {
            return Err(at(format!(
                "field `{fname}` can't be a bucket key (bool, i64, text, bytes, uuid, ref, or a set of them)"
            )));
        }
        let from = match from.as_str() {
            "account" => {
                if !matches!(ty, FieldType::Text | FieldType::Uuid | FieldType::Ref(_)) {
                    return Err(at(format!("field `{fname}` can't hold an account (uuid, ref or text)")));
                }
                KeyFrom::Account
            }
            p => match p.strip_prefix("param:") {
                Some(p) if is_ident(p) => KeyFrom::Param(p.to_owned()),
                _ => return Err(at(format!("key `{fname}`: `account` or `param:<name>`, not `{p}`"))),
            },
        };
        keys.push(Key { tag: f.tag, ty, from });
    }
    let since = rs.since.as_ref().map(|s| since_of(s, &field, &at)).transpose()?;
    let who = match rs.who.as_deref() {
        None | Some("members") => Who::Members,
        Some("anyone") => Who::Anyone,
        Some(w) => return Err(at(format!("unknown who `{w}` (members, anyone)"))),
    };
    let used: Vec<FieldTag> =
        filters.iter().map(|f| f.tag).chain(keys.iter().map(|k| k.tag)).chain(since.map(|s| s.tag)).collect();
    stream_sees(coll, &used, &keys, who).map_err(at)?;
    let id = Stream::rule_id(coll.id, &filters, &keys, since, name);
    Ok(Stream { name: name.to_owned(), id, collection: coll.id, kinds: rs.kinds.clone(), filters, keys, since, who })
}

/// A field a stream selects by: a live one whose values the server's database holds in clear.
fn stream_field<'a>(coll: &'a Collection, name: &str) -> Result<&'a Field, String> {
    match coll.fields.get(name) {
        Some(f) if f.server_encrypt.is_some() => {
            Err(format!("field `{name}` is encrypted on the server, which can't select by it"))
        }
        Some(f) if !f.retired => Ok(f),
        _ => Err(format!("no live field `{name}` in `{}`", coll.name)),
    }
}

/// A declared stream must not read past a collection's visibility: no `who = "anyone"` over a restricted
/// collection, and a `subject:` collection's streams key on the subject with `account`.
fn stream_sees(coll: &Collection, used: &[FieldTag], keys: &[Key], who: Who) -> Result<(), String> {
    if coll.restricted() && who == Who::Anyone {
        return Err(format!("collection `{}` has visibility: `who = \"anyone\"` would bypass it", coll.name));
    }
    // Which buckets hold a record would tell what a hidden field holds.
    if let Some(f) = used.iter().filter_map(|t| coll.field_by_tag(*t)).find(|f| f.visibility.is_restricted()) {
        return Err(format!("field `{}` has visibility: a stream can't filter, key or window on it", f.name));
    }
    // A declared stream's bucket is the same for every role, so a role change wouldn't send its rows again: what
    // a role sees of the fields would go stale. The visibility stream has a bucket per role class.
    if coll.fields.values().any(|f| matches!(f.visibility, Visibility::Roles(_))) {
        return Err(format!(
            "collection `{}` has fields visible by role: subscribe to `@visible/{}` instead",
            coll.name, coll.name
        ));
    }
    if let Visibility::Subject(tag) = &coll.visibility
        && !keys.iter().any(|k| k.tag == *tag && k.from == KeyFrom::Account)
    {
        let subject = coll.field_by_tag(*tag).map_or("", |f| f.name.as_str());
        return Err(format!(
            "collection `{}` is visible to its subjects only: the stream must key on `{subject}` with `account`",
            coll.name
        ));
    }
    Ok(())
}

/// A stream's `since`: an i64 field (Unix ms) and a window of 1–36500 days.
fn since_of<'a>(
    s: &RawSince,
    field: &impl Fn(&str) -> Result<&'a Field, SchemaError>,
    at: &impl Fn(String) -> SchemaError,
) -> Result<Since, SchemaError> {
    let f = field(&s.field)?;
    if f.ty != FieldType::I64 {
        return Err(at(format!("since: field `{}` must be i64 (Unix milliseconds)", s.field)));
    }
    if s.days == 0 || s.days > 36_500 {
        return Err(at("since: days must be 1–36500".into()));
    }
    Ok(Since { tag: f.tag, days: s.days })
}

fn scalar(ty: &FieldType) -> bool {
    matches!(
        ty,
        FieldType::Bool | FieldType::I64 | FieldType::F64 | FieldType::Text | FieldType::Uuid | FieldType::Ref(_)
    )
}

/// A filter's constant as the field's type.
fn json_value(v: &serde_json::Value, ty: &FieldType) -> Option<Value> {
    use serde_json::Value as J;
    match (ty, v) {
        (FieldType::Bool, J::Bool(b)) => Some(Value::Bool(*b)),
        (FieldType::I64, J::Number(n)) => n.as_i64().map(Value::I64),
        (FieldType::F64, J::Number(n)) => n.as_f64().map(Value::F64),
        (FieldType::Text, J::String(s)) => Some(Value::Text(s.clone())),
        (FieldType::Uuid | FieldType::Ref(_), J::String(s)) => {
            s.parse::<teisync_foundation::AccountId>().ok().map(|a| Value::Uuid(*a.as_bytes()))
        }
        _ => None,
    }
}

/// A field's `upload`: a blob field's mode (`sealed` when it names none); other fields have none.
fn upload_of(at: &str, ty: &FieldType, upload: Option<&str>) -> Result<Option<UploadMode>, SchemaError> {
    Ok(match (ty, upload) {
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
    })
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
    let merge = merge_of(&at, rf, &ty)?;
    if !merge_fits(merge, &ty) {
        return Err(bad(format!("field `{at}`: merge `{merge:?}` doesn't fit type `{}`", rf.ty)));
    }
    let upload = upload_of(&at, &ty, rf.upload.as_deref())?;
    let (variants, variant_specs) = variants_of(&at, &rf.variants)?;
    if !variant_specs.is_empty() && ty != FieldType::Blob {
        return Err(bad(format!("field `{at}`: only blob fields have variants")));
    }
    if (rf.max_bytes.is_some() || !rf.types.is_empty() || rf.retain.is_some()) && ty != FieldType::Blob {
        return Err(bad(format!("field `{at}`: only blob fields have `max_bytes`, `types` and `retain`")));
    }
    let retain_ms = match rf.retain.as_deref() {
        None => None,
        Some(r) => Some(crate::files::parse_retain(r).ok_or_else(|| {
            bad(format!("field `{at}`: `retain` is a whole number of `s`, `m`, `h` or `d` from 1 second to 36500 days, not `{r}`"))
        })?),
    };
    if rf.max_bytes == Some(0) {
        return Err(bad(format!("field `{at}`: `max_bytes` must be at least 1")));
    }
    if let Some(t) = rf.types.iter().find(|t| !crate::files::valid_media_pattern(t)) {
        return Err(bad(format!("field `{at}`: `{t}` in `types` is not `type/subtype`, `type/*` or `*/*`")));
    }
    if rf.franking && ty != FieldType::Bytes {
        return Err(bad(format!("field `{at}`: a franking field holds the 32-byte commitment: type `bytes`")));
    }
    if rf.local
        && (rf.franking
            || rf.exposed.is_some()
            || upload.is_some()
            || rf.server_encrypt.is_some()
            || rf.visibility.is_some())
    {
        return Err(bad(format!(
            "field `{at}`: a local field is never uploaded: no franking, exposed, blob, server_encrypt or visibility"
        )));
    }
    if let Some(g) = &rf.merge_group {
        if !is_ident(g) {
            return Err(bad(format!("field `{at}`: merge_group `{g}` must be lower_snake_case, 1–48 characters")));
        }
        if !matches!(merge, MergeKind::Lww | MergeKind::Ref) || rf.local || rf.franking || ty == FieldType::Blob {
            return Err(bad(format!(
                "field `{at}`: a merge_group holds synced last-writer-wins fields (merge lww or ref), not files or \
                 franking commitments"
            )));
        }
    }
    check_signature_field(&at, rf, &ty, merge)?;
    merge_flags(&at, rf, &ty, merge)?;
    Ok(Field {
        name: name.to_owned(),
        tag: FieldTag(rf.tag),
        ty,
        merge,
        max: rf.max,
        exposed: rf.exposed.clone(),
        upload,
        variants,
        variant_specs,
        max_bytes: rf.max_bytes,
        types: rf.types.clone(),
        retain_ms,
        retired: rf.retired,
        franking: rf.franking,
        class: rf.class,
        server_encrypt: rf.server_encrypt,
        visibility: Visibility::Space,
        local: rf.local,
        aliases: rf.aliases.clone(),
        merge_group: rf.merge_group.clone(),
        strict: rf.strict,
        signature: rf.signature,
        resettable: rf.resettable,
        deprecated: match &rf.deprecated {
            None | Some(RawDeprecated::Flag(false)) => None,
            Some(RawDeprecated::Flag(true)) => Some(String::new()),
            Some(RawDeprecated::Why(why)) => Some(why.clone()),
        },
    })
}

/// A field's merge kind: the one it names, else its type's default (`immutable` for a signature, which its create
/// writes once, design §7.8).
fn merge_of(at: &str, rf: &RawField, ty: &FieldType) -> Result<MergeKind, SchemaError> {
    match rf.merge.as_deref() {
        None if rf.signature => Ok(MergeKind::Immutable),
        None => Ok(default_merge(ty)),
        Some(m) => parse_merge(m).ok_or_else(|| bad(format!("field `{at}`: unknown merge `{m}`"))),
    }
}

/// A signature field (design §7.8) holds the record's signature: bytes, merged `immutable`, synced, and read by
/// everyone who reads the record.
fn check_signature_field(at: &str, rf: &RawField, ty: &FieldType, merge: MergeKind) -> Result<(), SchemaError> {
    if rf.signature
        && (*ty != FieldType::Bytes
            || merge != MergeKind::Immutable
            || rf.local
            || rf.franking
            || rf.merge_group.is_some()
            || rf.server_encrypt.is_some()
            || rf.exposed.is_some()
            || rf.visibility.is_some())
    {
        return Err(bad(format!(
            "field `{at}`: a signature field holds the record's signature: type `bytes`, merge `immutable`, synced \
             and read by everyone who reads the record (no local, franking, merge_group, server_encrypt, exposed or \
             visibility)"
        )));
    }
    Ok(())
}

/// The flags that change how a field's writes are checked or merged (design §4.2): `strict` and `resettable`, and
/// `first_wins`, which needs the server's order.
fn merge_flags(at: &str, rf: &RawField, ty: &FieldType, merge: MergeKind) -> Result<(), SchemaError> {
    // The server checks a strict ref's target in clear: not a value it seals.
    if rf.strict && (!matches!(ty, FieldType::Ref(_)) || rf.local || rf.server_encrypt.is_some()) {
        return Err(bad(format!("field `{at}`: only synced ref fields the server keeps in clear are `strict`")));
    }
    // A reset travels as its own op with a generation; a local field never travels.
    if rf.resettable && (!matches!(merge, MergeKind::Max | MergeKind::Min) || rf.local) {
        return Err(bad(format!("field `{at}`: only synced `max` and `min` fields are `resettable`")));
    }
    // The server's order decides: a field that never reaches it has none.
    if merge == MergeKind::FirstWins && rf.local {
        return Err(bad(format!("field `{at}`: a `first_wins` field is decided by the server's order: not `local`")));
    }
    Ok(())
}

/// Merge groups (design §4.2): each has at least two live fields, and its fields are read by
/// the same members and written under the same `access` group, since every write of one writes them all.
fn check_merge_groups(coll: &str, fields: &BTreeMap<String, Field>, permits: &Permits) -> Result<(), SchemaError> {
    let mut groups: BTreeMap<&str, Vec<&Field>> = BTreeMap::new();
    for f in fields.values().filter(|f| !f.retired) {
        if let Some(g) = &f.merge_group {
            groups.entry(g.as_str()).or_default().push(f);
        }
    }
    for (g, members) in &groups {
        let at = |m: &str| bad(format!("collection `{coll}`: merge_group `{g}` {m}"));
        if members.len() < 2 {
            return Err(at("needs at least two live fields"));
        }
        let access = |f: &Field| permits.groups.iter().find(|(_, a)| a.fields.contains(&f.tag)).map(|(n, _)| n);
        if members.iter().any(|f| f.visibility != members[0].visibility || access(f) != access(members[0])) {
            return Err(at("has fields with different visibility or access groups"));
        }
    }
    Ok(())
}

/// A field's aliases are names like any other, and none of them is the name or another alias of a field of the
/// same collection: a name on the way in must mean one field.
fn check_aliases(coll: &str, fields: &BTreeMap<String, Field>) -> Result<(), SchemaError> {
    let mut seen = BTreeSet::new();
    for f in fields.values() {
        for a in &f.aliases {
            if !is_ident(a) {
                return Err(bad(format!(
                    "field `{coll}.{}`: alias `{a}` must be lower_snake_case, 1–48 characters",
                    f.name
                )));
            }
            if a == "id" {
                return Err(bad(format!("field `{coll}.{}`: alias `id` names the record's id", f.name)));
            }
            if fields.contains_key(a) || !seen.insert(a.as_str()) {
                return Err(bad(format!(
                    "field `{coll}.{}`: alias `{a}` is the name or an alias of another field of `{coll}`",
                    f.name
                )));
            }
        }
    }
    Ok(())
}

/// The element type of a set or list; the type itself otherwise.
fn element(ty: &FieldType) -> FieldType {
    match ty {
        FieldType::Set(t) | FieldType::List(t) => (**t).clone(),
        t => t.clone(),
    }
}

/// The collection's visibility, with each field's set on it.
fn resolve_visibility(
    name: &str,
    rc: &RawCollection,
    fields: &mut BTreeMap<String, Field>,
) -> Result<Visibility, SchemaError> {
    let visibility = visibility_of(name, None, rc.visibility.as_deref(), fields)?;
    for (fname, rf) in &rc.fields {
        let v = visibility_of(name, Some(fname), rf.visibility.as_deref(), fields)?;
        if let Some(f) = fields.get_mut(fname) {
            f.visibility = v;
        }
    }
    Ok(visibility)
}

/// A collection's or field's `visibility`, its subject field resolved among the collection's fields: a live `uuid`
/// or `text` field, or a set or list of them.
fn visibility_of(
    coll: &str,
    field: Option<&str>,
    raw: Option<&str>,
    fields: &BTreeMap<String, Field>,
) -> Result<Visibility, SchemaError> {
    let at = field.map_or_else(|| format!("collection `{coll}`"), |f| format!("field `{coll}.{f}`"));
    let Some(raw) = raw else { return Ok(Visibility::Space) };
    match Visibility::parse(raw) {
        None => Err(bad(format!("{at}: unknown visibility `{raw}` (space, roles:[1, 2], subject:<field>)"))),
        Some(Declared::Space) => Ok(Visibility::Space),
        Some(Declared::Roles(r)) => Ok(Visibility::Roles(r)),
        Some(Declared::Subject(name)) => {
            let f = fields
                .get(name)
                .filter(|f| !f.retired)
                .ok_or_else(|| bad(format!("{at}: visibility subject `{name}` is no live field of `{coll}`")))?;
            if !matches!(element(&f.ty), FieldType::Uuid | FieldType::Text) {
                return Err(bad(format!(
                    "{at}: visibility subject `{name}` can't hold an account (uuid, text, or a set of them)"
                )));
            }
            Ok(Visibility::Subject(f.tag))
        }
    }
}

/// The implicit visibility stream of each restricted collection, checked, by name.
fn visible_streams(collections: &BTreeMap<String, Collection>) -> Result<BTreeMap<String, Visible>, SchemaError> {
    let mut visible = BTreeMap::new();
    for c in collections.values() {
        check_visibility(c)?;
        let subject_ty = match &c.visibility {
            Visibility::Subject(tag) => c.field_by_tag(*tag).map(|f| element(&f.ty)),
            _ => None,
        };
        if let Some(v) = Visible::of(c, subject_ty) {
            visible.insert(v.name.clone(), v);
        }
    }
    Ok(visible)
}

/// Visibility only where the server can enforce it: table collections it can read, with few enough role lists.
fn check_visibility(c: &Collection) -> Result<(), SchemaError> {
    if !c.restricted() {
        return Ok(());
    }
    let name = &c.name;
    if c.privacy == Privacy::Private {
        return Err(bad(format!(
            "collection `{name}`: visibility needs a collection the server reads; a private one is visible only to \
             members' devices, which hold it whole"
        )));
    }
    if c.kind != CollectionKind::Table {
        return Err(bad(format!("collection `{name}`: only table collections have visibility")));
    }
    let lists: BTreeSet<&Vec<u16>> = std::iter::once(&c.visibility)
        .chain(c.fields.values().map(|f| &f.visibility))
        .filter_map(|v| match v {
            Visibility::Roles(r) => Some(r),
            _ => None,
        })
        .collect();
    if lists.len() > MAX_ROLE_LISTS {
        return Err(bad(format!("collection `{name}`: at most {MAX_ROLE_LISTS} distinct role lists in visibility")));
    }
    Ok(())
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
        "map<max>" => MergeKind::MapMax,
        "map<min>" => MergeKind::MapMin,
        "first_wins" => MergeKind::FirstWins,
        "map<counter>" => MergeKind::MapCounter,
        "map<set>" => MergeKind::MapSet,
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
        // Each key keeps its largest (smallest) value, compared as `max` and `min` compare.
        MergeKind::MapMax | MergeKind::MapMin => matches!(
            ty,
            FieldType::Map(v) if matches!(**v, FieldType::I64 | FieldType::F64 | FieldType::Text | FieldType::Bytes)
        ),
        // Each key a counter, or a set of elements.
        MergeKind::MapCounter => matches!(ty, FieldType::Map(v) if **v == FieldType::I64),
        MergeKind::MapSet => matches!(ty, FieldType::Map(v) if matches!(**v, FieldType::Set(_))),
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
    fn variants_are_names_or_specs() {
        let s = Schema::from_toml(
            r#"
version = 1
[collections.post]
id = 1
[collections.post.fields]
old = { tag = 1, type = "blob", variants = ["thumb_256"] }
photo = { tag = 2, type = "blob", variants = { thumb = { max = 256, format = "webp" }, preview = { max = 1024 } } }
"#,
        )
        .unwrap();
        let c = s.collection("post").unwrap();
        assert_eq!(c.fields["old"].variants, vec!["thumb_256".to_owned()]);
        assert!(c.fields["old"].variant_specs.is_empty());
        let p = &c.fields["photo"];
        assert_eq!(p.variants, vec!["preview".to_owned(), "thumb".to_owned()]);
        assert_eq!(p.variant_specs["thumb"], VariantSpec { max: 256, format: VariantFormat::Webp });
        assert_eq!(p.variant_specs["preview"].format, VariantFormat::Jpeg, "jpeg by default");
        for bad in [
            r#"{ tag = 1, type = "blob", variants = { thumb = { max = 8 } } }"#,
            r#"{ tag = 1, type = "blob", variants = { thumb = { max = 5000 } } }"#,
            r#"{ tag = 1, type = "blob", variants = { thumb = { max = 256, format = "gif" } } }"#,
            r#"{ tag = 1, type = "blob", variants = { Thumb = { max = 256 } } }"#,
            r#"{ tag = 1, type = "blob", variants = { thumb = { max = 256, size = 1 } } }"#,
            r#"{ tag = 1, type = "bytes", variants = { thumb = { max = 256 } } }"#,
        ] {
            let toml = format!("version = 1\n[collections.post]\nid = 1\nfields = {{ f = {bad} }}\n");
            assert!(Schema::from_toml(&toml).is_err(), "{bad}");
        }
    }

    #[test]
    fn append_collections_name_a_parent() {
        let rides = r#"
version = 1
[collections.ride]
id = 1
[collections.ride.fields]
name = { tag = 1, type = "text" }
[collections.track]
id = 2
kind = "append"
parent = "ride"
[collections.obd_log]
id = 3
kind = "append"
parent = "ride"
on_delete = "keep"
[collections.samples]
id = 4
kind = "append"
"#;
        let s = Schema::from_toml(rides).unwrap();
        let p = |n: &str| s.collection(n).unwrap().parent.clone();
        assert_eq!(p("track"), Some(SeriesParent { collection: "ride".into(), on_delete: OnDelete::Cascade }));
        assert_eq!(p("obd_log").unwrap().on_delete, OnDelete::Keep);
        assert_eq!(p("samples"), None);
        let ride = s.collection("ride").unwrap();
        assert_eq!(ride.cascades(&s).map(|c| c.name.as_str()).collect::<Vec<_>>(), ["track"]);

        let refused = |extra: &str| Schema::from_toml(&format!("{rides}{extra}")).unwrap_err().to_string();
        assert!(refused("[collections.x]\nid = 9\nkind = \"append\"\nparent = \"nope\"\n").contains("not a table"));
        assert!(refused("[collections.x]\nid = 9\nkind = \"append\"\nparent = \"track\"\n").contains("not a table"));
        assert!(refused("[collections.x]\nid = 9\nparent = \"ride\"\n").contains("only append"));
        assert!(
            refused("[collections.x]\nid = 9\nkind = \"append\"\non_delete = \"keep\"\n").contains("needs a parent")
        );
        let odd = "[collections.x]\nid = 9\nkind = \"append\"\nparent = \"ride\"\non_delete = \"drop\"\n";
        assert!(refused(odd).contains("unknown on_delete"));
    }

    #[test]
    fn kv_collections_may_keep_only_their_latest_entries() {
        let s = Schema::from_toml(
            "version = 1\n[collections.prefs]\nid = 1\nkind = \"kv\"\n\
             [collections.last_position]\nid = 2\nkind = \"kv\"\nlog = \"latest\"\nttl_ms = 86400000\n\
             [collections.flags]\nid = 3\nkind = \"kv\"\nlog = \"latest\"\n",
        )
        .unwrap();
        let c = |n: &str| s.collection(n).unwrap();
        assert_eq!((c("prefs").log, c("prefs").latest(), c("prefs").kv_ttl_ms()), (KvLog::History, false, None));
        assert!(c("last_position").latest());
        assert_eq!(c("last_position").kv_ttl_ms(), Some(86_400_000));
        assert_eq!((c("flags").latest(), c("flags").kv_ttl_ms()), (true, None));

        let refused = |extra: &str| Schema::from_toml(&format!("version = 1\n{extra}")).unwrap_err().to_string();
        assert!(refused("[collections.x]\nid = 9\nlog = \"latest\"\n").contains("only kv"));
        assert!(refused("[collections.x]\nid = 9\nkind = \"kv\"\nlog = \"newest\"\n").contains("unknown log"));
        assert!(refused("[collections.x]\nid = 9\nkind = \"kv\"\nttl_ms = 5\n").contains("needs log"));
        let long = "[collections.x]\nid = 9\nkind = \"kv\"\nlog = \"latest\"\nttl_ms = 315360000001\n";
        assert!(refused(long).contains("at most"));
    }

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
    fn merge_groups() {
        let schema = |fields: &str, rest: &str| {
            Schema::from_toml(&format!(
                "version = 1\n[collections.p]\nid = 1\n{rest}\n[collections.p.fields]\n{fields}"
            ))
        };
        let ok = schema(
            r#"lat = { tag = 1, type = "f64", merge_group = "position" }
lon = { tag = 2, type = "f64", merge_group = "position" }
name = { tag = 3, type = "text" }
old = { tag = 4, type = "f64", merge_group = "position", retired = true }"#,
            "",
        )
        .unwrap();
        let p = ok.collection("p").unwrap();
        assert_eq!(p.merge_group(FieldTag(2)), vec![FieldTag(1), FieldTag(2)]);
        assert_eq!(p.merge_group(FieldTag(3)), Vec::<FieldTag>::new());
        assert_eq!(p.merge_group(FieldTag(4)), Vec::<FieldTag>::new(), "a retired field is in no group");
        let pair = |a: &str, b: &str| format!("x = {{ tag = 1, {a} }}\ny = {{ tag = 2, {b} }}");
        let g = r#"type = "i64", merge_group = "g""#;
        for (fields, rest, want) in [
            (pair(g, r#"type = "i64""#), String::new(), "at least two"),
            (pair(g, r#"type = "i64", merge_group = "G""#), String::new(), "lower_snake_case"),
            (pair(g, r#"type = "i64", merge = "max", merge_group = "g""#), String::new(), "lww or ref"),
            (pair(g, r#"type = "i64", local = true, merge_group = "g""#), String::new(), "lww or ref"),
            (pair(g, r#"type = "blob", merge_group = "g""#), String::new(), "not files"),
            (pair(g, r#"type = "bytes", franking = true, merge_group = "g""#), String::new(), "not files"),
            (pair(g, &format!("{g}, visibility = \"roles:[1]\"")), String::new(), "different visibility"),
            (pair(g, g), "[collections.p.access.groups.money]\nfields = [\"x\"]\nupdate = [1]".into(), "access groups"),
        ] {
            let e = schema(&fields, &rest).unwrap_err().to_string();
            assert!(e.contains(want), "{fields} {rest}: {e}");
        }
    }

    #[test]
    fn strict_refs() {
        let field = |f: &str| {
            Schema::from_toml(&format!("version = 1\n[collections.p]\nid = 1\nfields = {{ x = {{ tag = 1, {f} }} }}"))
        };
        let s = field(r#"type = "ref<p>", strict = true"#).unwrap();
        assert!(s.collection("p").unwrap().fields["x"].strict);
        for bad in [
            r#"type = "uuid", strict = true"#,
            r#"type = "ref<p>", strict = true, local = true"#,
            r#"type = "ref<p>", strict = true, server_encrypt = "space_key""#,
        ] {
            assert!(field(bad).unwrap_err().to_string().contains("strict"), "{bad}");
        }
    }

    #[test]
    fn typed_maps() {
        let field = |f: &str| {
            Schema::from_toml(&format!("version = 1\n[collections.p]\nid = 1\nfields = {{ x = {{ tag = 1, {f} }} }}"))
        };
        let s = field(r#"type = "map<i64>", merge = "map<max>""#).unwrap();
        assert_eq!(s.collection("p").unwrap().merge_kind(FieldTag(1)), Some(MergeKind::MapMax));
        assert_eq!(crate::merge_name(MergeKind::MapMin), "map<min>");
        field(r#"type = "map<text>", merge = "map<min>""#).unwrap();
        for bad in [r#"type = "map<bool>", merge = "map<max>""#, r#"type = "i64", merge = "map<max>""#] {
            assert!(field(bad).unwrap_err().to_string().contains("doesn't fit"), "{bad}");
        }
        // Each key a counter (`map<i64>`), or a set (`map<set<…>>`).
        let s = field(r#"type = "map<i64>", merge = "map<counter>""#).unwrap();
        assert_eq!(s.collection("p").unwrap().merge_kind(FieldTag(1)), Some(MergeKind::MapCounter));
        let s = field(r#"type = "map<set<uuid>>", merge = "map<set>""#).unwrap();
        assert_eq!(s.collection("p").unwrap().merge_kind(FieldTag(1)), Some(MergeKind::MapSet));
        assert_eq!(crate::merge_name(MergeKind::MapCounter), "map<counter>");
        assert_eq!(crate::merge_name(MergeKind::MapSet), "map<set>");
        for bad in [
            r#"type = "map<f64>", merge = "map<counter>""#,
            r#"type = "i64", merge = "map<counter>""#,
            r#"type = "map<text>", merge = "map<set>""#,
            r#"type = "set<text>", merge = "map<set>""#,
            r#"type = "map<list<text>>", merge = "map<set>""#,
        ] {
            assert!(field(bad).unwrap_err().to_string().contains("doesn't fit"), "{bad}");
        }
    }

    #[test]
    fn resettable_max_and_min() {
        let field = |f: &str| {
            Schema::from_toml(&format!("version = 1\n[collections.p]\nid = 1\nfields = {{ x = {{ tag = 1, {f} }} }}"))
        };
        let s = field(r#"type = "i64", merge = "max", resettable = true"#).unwrap();
        let f = s.collection("p").unwrap().field_by_tag(FieldTag(1)).unwrap();
        assert!(f.resettable && f.merge == MergeKind::Max);
        field(r#"type = "f64", merge = "min", resettable = true"#).unwrap();
        assert!(!field(r#"type = "i64", merge = "max""#).unwrap().collection("p").unwrap().fields["x"].resettable);
        for bad in [
            r#"type = "i64", resettable = true"#,
            r#"type = "i64", merge = "counter", resettable = true"#,
            r#"type = "i64", merge = "max", local = true, resettable = true"#,
        ] {
            assert!(field(bad).unwrap_err().to_string().contains("resettable"), "{bad}");
        }
    }

    #[test]
    fn first_wins() {
        let field = |f: &str| {
            Schema::from_toml(&format!("version = 1\n[collections.p]\nid = 1\nfields = {{ x = {{ tag = 1, {f} }} }}"))
        };
        let s = field(r#"type = "text", merge = "first_wins""#).unwrap();
        assert_eq!(s.collection("p").unwrap().merge_kind(FieldTag(1)), Some(MergeKind::FirstWins));
        assert_eq!(crate::merge_name(MergeKind::FirstWins), "first_wins");
        field(r#"type = "uuid", merge = "first_wins""#).unwrap();
        assert!(field(r#"type = "set<text>", merge = "first_wins""#).unwrap_err().to_string().contains("doesn't fit"));
        let local = field(r#"type = "text", merge = "first_wins", local = true"#).unwrap_err();
        assert!(local.to_string().contains("first_wins"), "{local}");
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

    #[test]
    fn collections_sync_unless_they_say_not_to() {
        let s = Schema::from_toml(
            "version = 1\n[collections.note]\nid = 1\n[collections.device_prefs]\nid = 2\nkind = \"kv\"\nsync = false",
        )
        .unwrap();
        assert!(s.collections["note"].sync);
        assert!(!s.collections["device_prefs"].sync);
        // A series syncs or not like its parent.
        let mixed = "version = 1\n[collections.ride]\nid = 1\nsync = false\n[collections.track]\nid = 2\n\
                     kind = \"append\"\nparent = \"ride\"";
        assert!(Schema::from_toml(mixed).is_err());
        assert!(Schema::from_toml(&format!("{mixed}\nsync = false")).is_ok());
    }

    #[test]
    fn space_kinds_say_which_roles_write() {
        let s = Schema::from_toml(
            "version = 1\n[spaces.workshop]\nwrite_roles = [4, 1, 4]\n[spaces.team]\nsync = \"rules\"",
        )
        .unwrap();
        assert_eq!(s.write_roles("workshop"), [1, 4], "sorted, once each");
        assert_eq!(s.write_roles("team"), DEFAULT_WRITE_ROLES, "declared without them: admins and writers");
        assert_eq!(s.write_roles("undeclared"), [1, 2]);
        assert!(Schema::from_toml("version = 1\n[spaces.closed]\nwrite_roles = []").is_err(), "nobody writes");
        let s = Schema::from_toml("version = 1\n[spaces.org]\nmembers = \"external\"").unwrap();
        assert_eq!(s.membership("org"), MembershipSource::External);
        assert_eq!(s.membership("team"), MembershipSource::Members);
        assert!(Schema::from_toml("version = 1\n[spaces.org]\nmembers = \"ldap\"").is_err());
    }

    #[test]
    fn a_local_field_is_never_uploaded() {
        let s = Schema::from_toml(
            "version = 1\n[collections.memo]\nid = 1\nfields = { cursor = { tag = 1, type = \"i64\", local = true }, \
             text = { tag = 2, type = \"text\" } }",
        )
        .unwrap();
        assert!(s.collections["memo"].fields["cursor"].local);
        assert!(!s.collections["memo"].fields["text"].local);
        for bad in [
            "c = { tag = 1, type = \"bytes\", local = true, franking = true }",
            "c = { tag = 1, type = \"text\", local = true, exposed = \"day_bucket\" }",
            "c = { tag = 1, type = \"text\", local = true, visibility = \"roles:[1]\" }",
            "c = { tag = 1, type = \"blob\", local = true }",
        ] {
            assert!(Schema::from_toml(&format!("version = 1\n[collections.m]\nid = 1\nfields = {{ {bad} }}")).is_err());
        }
    }

    #[test]
    fn history_days_is_for_tables_and_bounded() {
        let table = |days: u32| format!("version = 1\n[collections.note]\nid = 1\nhistory_days = {days}");
        assert_eq!(Schema::from_toml(&table(90)).unwrap().collections["note"].history_days, 90);
        assert_eq!(Schema::from_toml(&table(MAX_HISTORY_DAYS)).unwrap().collections["note"].history_days, 3650);
        assert_eq!(
            Schema::from_toml("version = 1\n[collections.note]\nid = 1").unwrap().collections["note"].history_days,
            0
        );
        assert!(Schema::from_toml(&table(MAX_HISTORY_DAYS + 1)).is_err());
        for kind in ["kv", "append"] {
            let toml = format!("version = 1\n[collections.p]\nid = 1\nkind = \"{kind}\"\nhistory_days = 30");
            assert!(Schema::from_toml(&toml).is_err(), "{kind}");
        }
    }

    #[test]
    fn fts_names_live_text_fields_of_a_table() {
        let fields = "fields = { title = { tag = 1, type = \"text\" }, tags = { tag = 2, type = \"list<text>\" }, \
                      n = { tag = 3, type = \"i64\" }, gone = { tag = 4, type = \"text\", retired = true }, \
                      memo = { tag = 5, type = \"text\", local = true }, \
                      label = { tag = 6, type = \"text\", aliases = [\"name\"] } }";
        let s = Schema::from_toml(&format!(
            "version = 1\n[collections.note]\nid = 1\n{fields}\nfts = [\"title\", \"tags\", \"memo\"]"
        ))
        .unwrap();
        assert_eq!(s.collections["note"].fts, ["title", "tags", "memo"]);
        let none = Schema::from_toml(&format!("version = 1\n[collections.note]\nid = 1\n{fields}")).unwrap();
        assert_eq!(none.collections["note"].fts, Vec::<String>::new(), "not searchable unless it says so");
        for bad in ["[\"n\"]", "[\"gone\"]", "[\"nothing\"]", "[\"title\", \"title\"]", "[\"name\"]"] {
            let toml = format!("version = 1\n[collections.note]\nid = 1\n{fields}\nfts = {bad}");
            assert!(Schema::from_toml(&toml).is_err(), "{bad}");
        }
        assert!(Schema::from_toml("version = 1\n[collections.p]\nid = 1\nkind = \"kv\"\nfts = [\"x\"]").is_err());
    }

    #[test]
    fn a_signed_collection_has_one_signature_field_it_signs_around() {
        let entry = |extra: &str, sig: &str| {
            format!(
                "version = 1\n[collections.service]\nid = 1\n{extra}\nfields = {{ work = {{ tag = 1, type = \"text\" }}, \
                 price = {{ tag = 2, type = \"i64\", visibility = \"roles:[1]\" }}, \
                 memo = {{ tag = 3, type = \"text\", local = true }}, \
                 owner = {{ tag = 4, type = \"text\", class = \"c3\" }}{sig} }}"
            )
        };
        let sig = ", sig = { tag = 9, type = \"bytes\", signature = true }";
        let s = Schema::from_toml(&entry("signed = true", sig)).unwrap();
        let c = &s.collections["service"];
        assert!(c.signed);
        let f = c.signature_field().unwrap();
        assert_eq!((f.tag, f.merge), (FieldTag(9), MergeKind::Immutable));
        let signable: Vec<&str> = c.fields.values().filter(|f| f.signable()).map(|f| f.name.as_str()).collect();
        assert_eq!(signable, ["work"], "not the signature, a hidden, local or sensitive field");
        let retired = ", sig = { tag = 9, type = \"bytes\", signature = true, retired = true }";
        assert!(!Schema::from_toml(&entry("", retired)).unwrap().collections["service"].signed, "signing turned off");
        let plain = Schema::from_toml(&entry("", "")).unwrap();
        assert!(!plain.collections["service"].signed && plain.collections["service"].signature_field().is_none());
        for (extra, sig, why) in [
            ("signed = true", "", "no signature field"),
            ("", sig, "a signature field outside a signed collection"),
            ("signed = true", ", sig = { tag = 9, type = \"text\", signature = true }", "not bytes"),
            (
                "signed = true",
                ", sig = { tag = 9, type = \"bytes\", merge = \"lww\", signature = true }",
                "not immutable",
            ),
            ("signed = true", ", sig = { tag = 9, type = \"bytes\", signature = true, local = true }", "local"),
            (
                "signed = true",
                ", sig = { tag = 9, type = \"bytes\", signature = true, visibility = \"roles:[1]\" }",
                "hidden",
            ),
            ("signed = true", &format!("{sig}, sig2 = {{ tag = 10, type = \"bytes\", signature = true }}"), "two"),
        ] {
            assert!(Schema::from_toml(&entry(extra, sig)).is_err(), "{why}");
        }
        let kv = "version = 1\n[collections.p]\nid = 1\nkind = \"kv\"\nsigned = true";
        assert!(Schema::from_toml(kv).is_err(), "tables only");
    }

    #[test]
    fn a_franking_field_holds_bytes_once_per_table() {
        let ok = Schema::from_toml(
            "version = 1\n[collections.message]\nid = 1\nfields = { body = { tag = 1, type = \"text\" }, \
             c = { tag = 2, type = \"bytes\", franking = true } }",
        )
        .unwrap();
        let message = &ok.collections["message"];
        assert_eq!(message.franking_field().map(|f| f.tag), Some(FieldTag(2)));
        assert!(!message.fields["body"].franking);
        for bad in [
            "version = 1\n[collections.m]\nid = 1\nfields = { c = { tag = 1, type = \"text\", franking = true } }",
            "version = 1\n[collections.m]\nid = 1\nfields = { c = { tag = 1, type = \"bytes\", franking = true }, \
             d = { tag = 2, type = \"bytes\", franking = true } }",
            "version = 1\n[collections.m]\nid = 1\nkind = \"append\"\nfields = { c = { tag = 1, type = \"bytes\", \
             franking = true } }",
        ] {
            assert!(Schema::from_toml(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_renamed_field_answers_to_its_aliases() {
        let s = Schema::from_toml(
            "version = 2\n[collections.ride]\nid = 1\nfields = { distance_m = { tag = 1, type = \"i64\", aliases = \
             [\"distance\", \"dist\"] }, speed = { tag = 2, type = \"f64\", deprecated = \"use pace\" }, \
             pace = { tag = 3, type = \"f64\", deprecated = true }, title = { tag = 4, type = \"text\", \
             deprecated = false } }",
        )
        .unwrap();
        let ride = &s.collections["ride"];
        assert_eq!(ride.field_named("distance").map(|f| f.tag), Some(FieldTag(1)));
        assert_eq!(ride.field_named("dist").map(|f| f.name.as_str()), Some("distance_m"));
        assert_eq!(ride.field_named("distance_m").map(|f| f.tag), Some(FieldTag(1)));
        assert!(ride.field_named("nope").is_none());
        assert_eq!(ride.fields["speed"].deprecated.as_deref(), Some("use pace"));
        assert_eq!(ride.fields["pace"].deprecated.as_deref(), Some(""));
        assert_eq!(ride.fields["title"].deprecated, None);
        assert_eq!(ride.fields["title"].aliases, Vec::<String>::new());
        for bad in [
            "a = { tag = 1, type = \"text\", aliases = [\"a\"] }",
            "a = { tag = 1, type = \"text\", aliases = [\"b\"] }, b = { tag = 2, type = \"text\" }",
            "a = { tag = 1, type = \"text\", aliases = [\"c\"] }, b = { tag = 2, type = \"text\", aliases = [\"c\"] }",
            "a = { tag = 1, type = \"text\", aliases = [\"c\", \"c\"] }",
            "a = { tag = 1, type = \"text\", aliases = [\"Not-A-Name\"] }",
            "a = { tag = 1, type = \"text\", deprecated = 3 }",
            "a = { tag = 1, type = \"text\", aliases = [\"id\"] }",
        ] {
            assert!(
                Schema::from_toml(&format!("version = 1\n[collections.m]\nid = 1\nfields = {{ {bad} }}")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn load_by_recency() {
        let ok = |load: &str| {
            Schema::from_toml(&format!(
                "version = 1\n[collections.chat]\nid = 1\nload = {load}\nfields = {{ title = {{ tag = 1, type = \"text\" \
                 }}, last_at = {{ tag = 2, type = \"i64\" }} }}"
            ))
            .map(|s| s.collections["chat"].load)
        };
        let day = 86_400_000;
        assert_eq!(ok("\"lazy\"").unwrap(), Load::Lazy);
        assert_eq!(
            ok("{ instant_within = \"30d\", by = \"last_at\", else = \"lazy\" }").unwrap(),
            Load::Recent { within_ms: 30 * day, by: FieldTag(2) }
        );
        assert_eq!(
            ok("{ instant_within = \"36h\", by = \"last_at\" }").unwrap().recent(),
            Some((36 * 3_600_000, FieldTag(2)))
        );
        for bad in [
            "{ instant_within = \"30d\", by = \"title\" }",
            "{ instant_within = \"30d\", by = \"nope\" }",
            "{ instant_within = \"2h\", by = \"last_at\" }",
            "{ instant_within = \"30\", by = \"last_at\" }",
            "{ instant_within = \"30d\", by = \"last_at\", else = \"on_demand\" }",
            "{ instant_within = \"30d\", by = \"last_at\", keep = 1 }",
            "\"soon\"",
        ] {
            assert!(ok(bad).is_err(), "{bad}");
        }
        let kv =
            "version = 1\n[collections.prefs]\nid = 1\nkind = \"kv\"\nload = { instant_within = \"30d\", by = \"x\" }";
        assert!(Schema::from_toml(kv).is_err());
        let local = "version = 1\n[collections.c]\nid = 1\nsync = false\nload = { instant_within = \"30d\", by = \"at\" }\n\
                     fields = { at = { tag = 1, type = \"i64\" } }";
        assert!(Schema::from_toml(local).is_err());
        let json = r#"{"version": 1, "collections": {"chat": {"id": 1, "load": {"instant_within": "30d", "by": "at"},
            "fields": {"at": {"tag": 1, "type": "i64"}}}}}"#;
        assert_eq!(Schema::from_json(json).unwrap().collections["chat"].load.recent(), Some((30 * day, FieldTag(1))));
    }
}
