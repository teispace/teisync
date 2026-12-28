//! The validated schema model.

use std::collections::{BTreeMap, BTreeSet};

use teisync_foundation::{CollectionId, FieldTag};
use teisync_merge::{DeletePolicy, MergeKind};

use crate::permits::Permits;
use crate::protect::{FieldClass, ServerEncrypt};
use crate::rules::{DEFAULT_WRITE_ROLES, MembershipSource, SpaceKind, Stream, SyncMode};
use crate::visibility::{Visibility, Visible};

/// A whole app schema.
#[derive(Clone, PartialEq, Debug)]
pub struct Schema {
    /// The schema version, raised with every change; sent in change sets and the handshake.
    pub version: u32,
    /// Collections by name.
    pub collections: BTreeMap<String, Collection>,
    /// Ephemeral channels by name (presence, typing, live location): never stored.
    pub channels: BTreeMap<String, Channel>,
    /// Sync rules by name (design §6.3): what part of a collection a subscribing device holds.
    pub streams: BTreeMap<String, Stream>,
    /// Space kinds that declare how they sync (kinds not listed sync in full).
    pub spaces: BTreeMap<String, SpaceKind>,
    /// The implicit visibility streams of restricted collections (design §6.3.2), by name (`@visible/<name>`).
    pub visible: BTreeMap<String, Visible>,
}

/// An ephemeral channel (design §6.6): messages fan out to the space's connected members and are never stored.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Channel {
    /// Its name.
    pub name: String,
    /// The largest payload, in bytes (sealed size in private spaces).
    pub max_bytes: u32,
    /// Messages one connection may send per second on it, per space (bursts up to twice that).
    pub per_second: u32,
    /// How long receivers keep a message (presence expires unless refreshed), in milliseconds.
    pub ttl_ms: u32,
}

impl Schema {
    /// A collection by name.
    pub fn collection(&self, name: &str) -> Option<&Collection> {
        self.collections.get(name)
    }

    /// A collection by id.
    pub fn by_id(&self, id: CollectionId) -> Option<&Collection> {
        self.collections.values().find(|c| c.id == id)
    }

    /// How spaces of `kind` sync.
    pub fn sync_mode(&self, kind: &str) -> SyncMode {
        self.spaces.get(kind).map_or(SyncMode::Full, |k| k.sync)
    }

    /// The member roles that may write spaces of `kind`, sorted ([`DEFAULT_WRITE_ROLES`] when the kind isn't
    /// declared or doesn't say).
    pub fn write_roles(&self, kind: &str) -> &[u16] {
        self.spaces.get(kind).map_or(DEFAULT_WRITE_ROLES, |k| k.write_roles.as_slice())
    }

    /// The oldest schema version whose rules spaces of `kind` take (`min_rules`, design §14.1 Rules; 0 when the kind
    /// doesn't say). In private spaces an admin's device signs it into the space's rules policy: the server then
    /// holds back sealed changes there from sessions on an older schema, and devices on one neither seal nor open there.
    pub fn min_rules(&self, kind: &str) -> u32 {
        self.spaces.get(kind).map_or(0, |k| k.min_rules)
    }

    /// Where the members of spaces of `kind` come from ([`MembershipSource::Members`] when the kind isn't declared).
    pub fn membership(&self, kind: &str) -> MembershipSource {
        self.spaces.get(kind).map_or(MembershipSource::Members, |k| k.members)
    }

    /// The streams that read collection `coll`.
    pub fn streams_on(&self, coll: CollectionId) -> impl Iterator<Item = &Stream> {
        self.streams.values().filter(move |s| s.collection == coll)
    }

    /// A declared stream by name (not an implicit visibility stream: those resolve per role, [`Schema::visible`]).
    pub fn stream(&self, name: &str) -> Option<&Stream> {
        self.streams.get(name)
    }

    /// An implicit visibility stream by name (`@visible/<collection>`).
    pub fn visible(&self, name: &str) -> Option<&Visible> {
        self.visible.get(name)
    }

    /// The implicit visibility stream of collection `coll`, when it is restricted.
    pub fn visible_for(&self, coll: CollectionId) -> Option<&Visible> {
        self.visible.values().find(|v| v.collection == coll)
    }

    /// Every stream a commit indexes into buckets: the declared ones and each role class of every visibility
    /// stream.
    pub fn rule_streams(&self) -> impl Iterator<Item = &Stream> {
        self.streams.values().chain(self.visible.values().flat_map(Visible::streams))
    }

    /// Whether collection `coll` is restricted (design §6.3.2): its ops never travel in a space's log.
    pub fn restricted(&self, coll: CollectionId) -> bool {
        self.by_id(coll).is_some_and(Collection::restricted)
    }
}

/// How a collection stores its data.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CollectionKind {
    /// Records with typed fields, indexes and queries.
    Table,
    /// A key-value map, last writer wins per key.
    Kv,
    /// High-volume append-only items, stored as immutable chunks.
    Append,
}

/// When a collection's data comes to a device.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum Load {
    /// With the first sync of its space.
    #[default]
    Instant,
    /// In the background, after instant data.
    Lazy,
    /// Only when asked for (opening a screen, a query).
    OnDemand,
    /// Instant and never evicted.
    Pinned,
    /// Server data kept as an evictable cache (feeds).
    Cache,
    /// By recency (`load = { instant_within = "30d", by = "last_at" }`, design §6.3): records whose `by` field (an
    /// `i64` of Unix milliseconds) is within the window stay on a device; older ones leave it, and opening one
    /// fetches it again (`else = "lazy"`, the only fallback so far). A record with no `by` value stays.
    Recent {
        /// The window, in milliseconds.
        within_ms: u64,
        /// The `i64` field (Unix milliseconds) that dates a record.
        by: FieldTag,
    },
}

impl Load {
    /// The window and field of a collection that loads by recency.
    pub fn recent(self) -> Option<(u64, FieldTag)> {
        match self {
            Load::Recent { within_ms, by } => Some((within_ms, by)),
            _ => None,
        }
    }
}

/// Whether a collection may be readable by the server.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum Privacy {
    /// Follows its space's mode.
    #[default]
    Inherit,
    /// Always end-to-end encrypted, even inside a readable space.
    Private,
}

/// How a blob field's bytes are stored (design §9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum UploadMode {
    /// Inside the record (16 KiB or less).
    Inline,
    /// Readable by the server; presigned upload; processing hooks and a CDN.
    Direct,
    /// End-to-end encrypted fixed-size chunks.
    #[default]
    Sealed,
    /// End-to-end encrypted content-defined chunks, deduplicated per space.
    SealedCdc,
    /// A URL the app manages.
    External,
}

/// How a device makes one variant of an image (design §9): scaled to fit `max` pixels on its longer side, never up,
/// and encoded as `format`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct VariantSpec {
    /// The longest side in pixels (16–4096).
    pub max: u32,
    /// The encoding.
    pub format: VariantFormat,
}

/// A variant's encoding.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[non_exhaustive]
pub enum VariantFormat {
    /// JPEG (quality 80): small; no transparency.
    #[default]
    Jpeg,
    /// PNG: lossless, with transparency.
    Png,
    /// WebP, lossless, with transparency.
    Webp,
}

impl VariantFormat {
    /// The media type of its files.
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Webp => "image/webp",
        }
    }

    /// Its name in a schema (`jpeg`, `png`, `webp`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Png => "png",
            Self::Webp => "webp",
        }
    }
}

/// A field's type.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum FieldType {
    /// True or false.
    Bool,
    /// 64-bit integer.
    I64,
    /// 64-bit float.
    F64,
    /// UTF-8 text.
    Text,
    /// Raw bytes.
    Bytes,
    /// A 16-byte id.
    Uuid,
    /// A reference to a record of the named collection.
    Ref(String),
    /// A file.
    Blob,
    /// An ordered list.
    List(Box<FieldType>),
    /// A set of elements.
    Set(Box<FieldType>),
    /// A map from text keys to values.
    Map(Box<FieldType>),
    /// Any value.
    Any,
}

impl FieldType {
    /// Whether full-text search can read it (`fts`): text, or a list or set of text.
    pub fn is_text_like(&self) -> bool {
        match self {
            Self::Text => true,
            Self::List(t) | Self::Set(t) => **t == Self::Text,
            _ => false,
        }
    }
}

/// A merge kind as the schema writes it (`lww`, `map<max>`…).
pub fn merge_name(m: MergeKind) -> &'static str {
    match m {
        MergeKind::Max => "max",
        MergeKind::Min => "min",
        MergeKind::Counter => "counter",
        MergeKind::Set => "set",
        MergeKind::Map => "map",
        MergeKind::Order => "order",
        MergeKind::Ref => "ref",
        MergeKind::Immutable => "immutable",
        MergeKind::Review => "review",
        MergeKind::MapMax => "map<max>",
        MergeKind::MapMin => "map<min>",
        MergeKind::FirstWins => "first_wins",
        MergeKind::MapCounter => "map<counter>",
        MergeKind::MapSet => "map<set>",
        _ => "lww",
    }
}

/// One field.
#[derive(Clone, PartialEq, Debug)]
#[allow(clippy::struct_excessive_bools)] // each is its own schema key
pub struct Field {
    /// Its name.
    pub name: String,
    /// Its tag; never reused.
    pub tag: FieldTag,
    /// Its type.
    pub ty: FieldType,
    /// How concurrent writes combine.
    pub merge: MergeKind,
    /// The largest length (text, bytes) or element count (list, set, map), if limited.
    pub max: Option<u32>,
    /// Opt-in metadata a private space exposes to the server (`day_bucket`…), listed in the privacy manifest.
    pub exposed: Option<String>,
    /// Blob fields: how the bytes are stored.
    pub upload: Option<UploadMode>,
    /// Blob fields: variants made from the file (`thumb_256`…), by name; from either form of `variants`.
    pub variants: Vec<String>,
    /// Blob fields: how the device makes each variant it makes (`variants = { thumb = { max = 256 } }`), by name;
    /// empty for the names-only form, whose variants something else makes.
    pub variant_specs: BTreeMap<String, VariantSpec>,
    /// Blob fields: the largest file in bytes (`max_bytes`), checked on the device and by the server (design §9).
    pub max_bytes: Option<u64>,
    /// Blob fields: the media types a file may have (`types = ["image/*", "application/pdf"]`); empty takes any.
    pub types: Vec<String>,
    /// Blob fields: how long the server keeps a file after its commit (`retain = "24h"`), in milliseconds; `None`
    /// keeps it until released (design §9).
    pub retain_ms: Option<u64>,
    /// Retired: no longer written or shown; its tag stays taken.
    pub retired: bool,
    /// Bytes fields: holds the message franking commitment (design §7.6). In a private space, a change that
    /// writes it carries the record and the commitment in its sealed header, for the server to tag.
    pub franking: bool,
    /// How sensitive its values are (design §5.1); `None` when the schema doesn't say.
    pub class: Option<FieldClass>,
    /// The key the server seals its values with in readable and server spaces; `None` keeps them plain there.
    pub server_encrypt: Option<ServerEncrypt>,
    /// Who may read its values, within those who see the record (design §6.3.2).
    pub visibility: Visibility,
    /// Device-only (`local = true`): written and read like any field, never uploaded, and kept on this device
    /// across merges (in a side table).
    pub local: bool,
    /// Names it had before a rename (`aliases = ["distance"]`), still accepted wherever a field is named on the way
    /// in: backends' JSON ops, device writes, imports. Reads, events and exports use [`Field::name`]. A device renames
    /// an alias's column to the name when it opens (design §5.2).
    pub aliases: Vec<String>,
    /// Deprecated (`deprecated = true`, or the reason as text): it still syncs, and generated code marks its writes
    /// deprecated. `Some("")` when no reason is given.
    pub deprecated: Option<String>,
    /// The merge group it belongs to (`merge_group = "position"`, design §4.2): fields that change together. Every
    /// write of one of them writes them all with one stamp, so concurrent edits never mix halves of two writes. Not
    /// the `access` table's groups, which share permissions.
    pub merge_group: Option<String>,
    /// Ref fields: strict (`strict = true`, design §4.2). In readable and server spaces the server refuses a write
    /// that points it at no live record of the target collection (`missing_ref`); a record it points at may still be
    /// deleted, which leaves the reference dangling as any `ref`.
    pub strict: bool,
    /// Bytes fields of a `signed` collection: holds the record's signature (`signature = true`, design §7.8), which
    /// the device that creates the record writes; apps never write it. Merge `immutable`.
    pub signature: bool,
    /// `max` and `min` fields: resettable (`resettable = true`, design §4.2). Writes carry a generation: a set
    /// writes at the generation the device shows and a reset at one more, so a reset beats every value before it
    /// (a high score that starts over each season). Writes travel as `Reset` ops, which servers and devices
    /// released before them skip or refuse.
    pub resettable: bool,
}

impl Field {
    /// Whether a record's signature covers this field's value (design §7.8): one that may go wherever the
    /// signature field goes. A signature carries the values it signed, in clear to everyone who reads the record and
    /// to events for the app's backend, so it leaves out the signature itself, `local` fields, fields with their own
    /// visibility (or `read` group), `server_encrypt` fields and sensitive or secret ones (`c3`, `c4`): it never
    /// shows a reader a value hidden from it, nor puts a sealed or sensitive value where it may not go.
    pub fn signable(&self) -> bool {
        !self.signature && self.may_index_on_server()
    }
}

/// One collection.
#[derive(Clone, PartialEq, Debug)]
pub struct Collection {
    /// Its name.
    pub name: String,
    /// Its id; never reused.
    pub id: CollectionId,
    /// How it stores data.
    pub kind: CollectionKind,
    /// When its data comes to a device.
    pub load: Load,
    /// Whether the server may read it.
    pub privacy: Privacy,
    /// Who may read its records, in readable and server spaces (design §6.3.2).
    pub visibility: Visibility,
    /// Who may create, update and delete its records, by role (design §14.1 Rules).
    pub permits: Permits,
    /// The write rule's name (resolved by the rules engine).
    pub write: String,
    /// Days a deleted record of a table collection stays in Trash before the server expires it for good, in
    /// readable and server spaces (design §6.5); 0 keeps it until Trash is emptied.
    pub retention_days: u32,
    /// Edit-versus-delete policy.
    pub delete: DeletePolicy,
    /// Fields by name.
    pub fields: BTreeMap<String, Field>,
    /// Indexes by name: field names in order.
    pub indexes: BTreeMap<String, Vec<String>>,
    /// Table collections only: the text fields full-text search reads (`fts = ["title", "notes"]`), in order; empty
    /// when the collection isn't searchable. Devices keep an FTS5 index of them inside the store (design §14.2 B6).
    pub fts: Vec<String>,
    /// Kv collections only: what the log keeps of its writes (design §5).
    pub log: KvLog,
    /// Append collections only: the table collection whose records own this collection's series (a ride owns
    /// its track). Such a collection holds series chunks, never plain items.
    pub parent: Option<SeriesParent>,
    /// Whether its data syncs (the default). `sync = false` keeps it on the device: its writes never enter the
    /// outbox and no server ever sees them (device settings, peripheral ids, captures).
    pub sync: bool,
    /// The field that says whose data a record is (an account, or any id the app gives a person): the key of
    /// `server_encrypt = "subject_key"` fields. Immutable.
    pub subject: Option<FieldTag>,
    /// Table collections only: how many days each device keeps a record's history (`history_days`; 0, the
    /// default, keeps none): which change altered which fields from what to what, for `history` and `undo`
    /// (design §8b). Entries go after that many days, and past [`HISTORY_PER_RECORD`](crate::HISTORY_PER_RECORD)
    /// for one record.
    pub history_days: u32,
    /// Table collections only: `signed = true` (design §7.8). The device that creates a record signs the values its
    /// create wrote into the collection's signature field ([`Collection::signature_field`]), with its device
    /// certificate, so anyone who reads the record can check who wrote what, after compaction and moves too.
    pub signed: bool,
}

/// What a kv collection's log keeps of its writes (design §5).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum KvLog {
    /// Every write, until the history window: the default.
    #[default]
    History,
    /// Only each key's latest write (last-known values, such as a member's position): the server drops a change
    /// once a newer one for the same key arrives, and a write carries one key and nothing else.
    Latest {
        /// How long an entry lives after the write that made it, in milliseconds (`ttl_ms`); `None` until it is
        /// replaced or deleted. Devices hide an entry once it has passed, and the server drops it.
        ttl_ms: Option<u64>,
    },
}

/// The owner of an append collection's series.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SeriesParent {
    /// The parent collection (a table).
    pub collection: String,
    /// What deleting a parent record does to its series.
    pub on_delete: OnDelete,
}

/// What deleting a parent record does to its series.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum OnDelete {
    /// The delete also deletes the series, for good, in the same change (the default).
    #[default]
    Cascade,
    /// The series stays; the app deletes it itself.
    Keep,
}

impl Collection {
    /// A field by its name or one of its [aliases](Field::aliases), as callers name fields on the way in.
    pub fn field_named(&self, name: &str) -> Option<&Field> {
        self.fields.get(name).or_else(|| self.fields.values().find(|f| f.aliases.iter().any(|a| a == name)))
    }

    /// A field by tag.
    pub fn field_by_tag(&self, tag: FieldTag) -> Option<&Field> {
        self.fields.values().find(|f| f.tag == tag)
    }

    /// The merge kind of a tag; `None` for tags this schema doesn't know.
    pub fn merge_kind(&self, tag: FieldTag) -> Option<MergeKind> {
        self.field_by_tag(tag).map(|f| f.merge)
    }

    /// The live fields of the merge group `tag` is in, in tag order, itself included; empty when it is in none.
    pub fn merge_group(&self, tag: FieldTag) -> Vec<FieldTag> {
        let Some(group) = self.field_by_tag(tag).filter(|f| !f.retired).and_then(|f| f.merge_group.as_ref()) else {
            return Vec::new();
        };
        self.live_fields().into_iter().filter(|f| f.merge_group.as_ref() == Some(group)).map(|f| f.tag).collect()
    }

    /// The fields missing from the merge groups that `written` (the fields one change writes on one record) holds
    /// only part of; empty when every group it touches is whole.
    pub fn merge_group_rest(&self, written: &BTreeSet<FieldTag>) -> BTreeSet<FieldTag> {
        written.iter().flat_map(|t| self.merge_group(*t)).filter(|t| !written.contains(t)).collect()
    }

    /// Whether the collection's data lives only in the change log: key-value entries and series chunks, which a
    /// server doesn't fold into records (so it can't bootstrap a device from records without them).
    pub fn log_only(&self) -> bool {
        self.kind == CollectionKind::Kv || (self.kind == CollectionKind::Append && self.parent.is_some())
    }

    /// Whether it is a kv collection that keeps only its latest entries ([`KvLog::Latest`]).
    pub fn latest(&self) -> bool {
        self.kind == CollectionKind::Kv && matches!(self.log, KvLog::Latest { .. })
    }

    /// How long an entry of a kv collection that keeps only its latest entries lives after its write, in
    /// milliseconds; `None` when it lives until replaced or deleted.
    pub fn kv_ttl_ms(&self) -> Option<u64> {
        match self.log {
            KvLog::Latest { ttl_ms } if self.kind == CollectionKind::Kv => ttl_ms,
            _ => None,
        }
    }

    /// Whether the server expires this collection's Trash (design §6.5): a table collection with `retention_days`.
    pub fn expires_trash(&self) -> bool {
        self.kind == CollectionKind::Table && self.retention_days > 0
    }

    /// The append collections whose series belong to records of this collection and go when one is deleted.
    pub fn cascades<'a>(&'a self, schema: &'a Schema) -> impl Iterator<Item = &'a Collection> + 'a {
        schema.collections.values().filter(move |c| {
            c.parent.as_ref().is_some_and(|p| p.collection == self.name && p.on_delete == OnDelete::Cascade)
        })
    }

    /// The live signature field of a `signed` collection (design §7.8).
    pub fn signature_field(&self) -> Option<&Field> {
        self.fields.values().find(|f| f.signature && !f.retired).filter(|_| self.signed)
    }

    /// The live franking field, if the collection has one.
    pub fn franking_field(&self) -> Option<&Field> {
        self.fields.values().find(|f| f.franking && !f.retired)
    }

    /// Live (not retired) fields in tag order.
    pub fn live_fields(&self) -> Vec<&Field> {
        let mut v: Vec<&Field> = self.fields.values().filter(|f| !f.retired).collect();
        v.sort_by_key(|f| f.tag);
        v
    }
}
