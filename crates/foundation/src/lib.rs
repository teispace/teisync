//! Identifiers, clocks, sequence numbers, cursors, values and error kinds shared by every teisync crate.
//!
//! Everything here is part of the frozen formats in `docs/design.md` §3 and §4.1: ids are 16 bytes, the hybrid
//! logical clock is a `u64` (48-bit milliseconds, 16-bit counter), the space sequence is a gap-free `u64`, and a
//! cursor is opaque versioned bytes. Changing any of them needs a new format version and a migration.

mod bloom;
mod bucket;
mod cursor;
mod digest;
mod error;
mod field_key;
mod hlc;
mod ids;
mod seq;
mod series;
mod space;
mod value;

pub use bloom::{BLOOM_MAX_BYTES, Bloom};
pub use bucket::{BucketId, BucketPos};
pub use cursor::{Cursor, CursorError};
pub use digest::{fingerprint, fingerprint_sum, spaces_digest};
pub use error::ErrorKind;
pub use field_key::{FieldKeyName, FieldKeyScope};
pub use hlc::{Clock, Hlc, HlcClock, HlcError, MAX_DRIFT_MS, Stamp, SystemClock, within_drift};
pub use ids::{AccountId, ChangeId, CollectionId, DeviceId, FieldTag, IdParseError, RecordId, SpaceId, TenantId};
pub use seq::{DeviceSeq, Seq};
pub use series::{MAX_COLUMNS, MAX_VALUES, Points, SeriesError, SeriesKey};
pub use space::{SpaceGrant, SpaceMode, SpaceStatus};
pub use value::{BlobRefBytes, Value};

/// `pairs` as a map (a `BTreeMap`, or serde_json's `Map`): what `pairs.into_iter().collect()` gives, where a later
/// pair replaces an earlier one with the same key.
///
/// It is there for the size of the mobile libraries. Collecting an iterator straight into a `BTreeMap` sorts the
/// pairs with a closure whose type depends on the iterator's, so every such `collect()` compiles its own copy of the
/// standard library's sort, about 2 KB of machine code each. Collected into a `Vec` first and handed here
/// (`collect_map(it.collect())`), there is one copy per map type; the `Vec` is the one `collect()` builds anyway.
pub fn collect_map<K, V, M: FromIterator<(K, V)>>(pairs: Vec<(K, V)>) -> M {
    pairs.into_iter().collect()
}
