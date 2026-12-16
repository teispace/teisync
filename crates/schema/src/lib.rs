//! The app's schema (design §5): collections, fields, merge kinds, load and upload rules.
//!
//! A schema is declared once, as TOML or JSON loaded at run time (so one engine binary serves any app), and
//! checked here: unique ids and tags, merge kinds that fit their types, references and indexes that exist.
//! From it come the device tables ([`sqlite`]), the wire field maps and the typed SDK code.
//!
//! Sync rules ([`rules`]) say which records of a collection a subscribing device holds.
//!
//! Evolution is additive: new collections, new tags, new mutation versions. A field is retired, never reused.

pub mod export;
mod model;
mod parse;
pub mod rules;
pub mod sqlite;

pub use model::{
    Channel, Collection, CollectionKind, Field, FieldType, Load, OnDelete, Privacy, Schema, SeriesParent, UploadMode,
};
pub use parse::{MAX_HISTORY_DAYS, SchemaError};
pub use rules::{BucketId, RuleId, SpaceKind, Stream, SyncMode, Who};
