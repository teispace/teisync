//! The app's schema (design §5): collections, fields, merge kinds, load and upload rules.
//!
//! A schema is declared once, as TOML or JSON loaded at run time (so one engine binary serves any app), and
//! checked here: unique ids and tags, merge kinds that fit their types, references and indexes that exist.
//! From it come the device tables ([`sqlite`]), the wire field maps and the typed SDK code.
//!
//! Sync rules ([`rules`]) say which records of a collection a subscribing device holds, and visibility
//! ([`visibility`]) which records and fields each member may read. Roles per space kind and who may create, update
//! and delete in each collection and field group are [`permits`].
//!
//! Field classes and server-side encryption ([`protect`]) say how sensitive a value is and whether the server's
//! database holds it sealed.
//!
//! Evolution is additive: new collections, new tags, new mutation versions. A field is retired, never reused.
//! [`evolution`] compares two versions of a schema and says which changes apps and servers can live with.

pub mod cel;
#[cfg(any(test, feature = "conformance"))]
pub mod conformance;
pub mod evolution;
pub mod files;
pub mod json;
mod model;
mod parse;
pub mod permits;
pub mod protect;
pub mod rules;
pub mod search;
pub mod sqlite;
pub mod visibility;

pub use files::{FilePolicy, FileRefusal};
pub use model::{
    Channel, Collection, CollectionKind, Field, FieldType, KvLog, Load, OnDelete, Privacy, Schema, SeriesParent,
    UploadMode, VariantFormat, VariantSpec, merge_name,
};
pub use parse::{HISTORY_PER_RECORD, MAX_HISTORY_DAYS, SchemaError};
pub use permits::{Act, FieldGroup, KindRules, Permits, Rule};
pub use protect::{FieldClass, PrivacyManifest, ServerEncrypt};
pub use rules::{BucketId, DEFAULT_WRITE_ROLES, MembershipSource, RuleId, SpaceKind, Stream, SyncMode, Who};
pub use visibility::{Reader, Visibility, Visible};
