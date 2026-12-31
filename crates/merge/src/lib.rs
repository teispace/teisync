//! Merge kinds, ops and change sets (design §4). Pure and free of I/O.
//!
//! Every op is deterministic, commutative, associative and idempotent per change, so devices converge whatever
//! order they apply changes in. That is what lets a server that can't read a private space still order it, and
//! lets the device store rebase its pending writes over remote changes without running app code.

mod change;
mod field;
mod kv;
mod record;

pub use change::{
    ChangeSet, MAX_CHANGE_OPS, MAX_MONTHS, MutationCall, Op, SeriesChunk, SeriesIndex, created_months, kv_key,
    series_index,
};
pub use field::{COUNTER_RECENT, FieldState, MergeKind, SetElement, Tally};
pub use kv::KvEntry;
pub use record::{ApplyError, Counted, DeletePolicy, MAX_REDIRECT_HOPS, Record};
