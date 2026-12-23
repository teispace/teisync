//! SQLite3 Multiple Ciphers (sqlite3mc) for the device store, behind the `cipher` feature (design §7.5, §10).
//!
//! With `cipher`, the build script compiles sqlite3mc and links it in place of rusqlite's SQLite (bundled or
//! system): `libsqlite3-sys` is switched to `in_gecko`, so it emits no SQLite of its own. sqlite3mc is SQLite with a
//! codec, so an unkeyed store reads and writes plain SQLite files as before, and `teisync_store::Store::open_keyed`
//! switches it to SQLCipher v4's scheme and keys it: the files are SQLCipher v4 files, which SQLCipher itself opens
//! with the same raw key.
//!
//! Only the SQLCipher scheme is compiled in. Temporary tables and sorts always stay in memory (`SQLITE_TEMP_STORE=3`,
//! which `PRAGMA temp_store` can't override), since the codec covers the database and its WAL but not temporary
//! files.
//!
//! Without `cipher` this crate is empty and the store links plain SQLite, where a store key fails with
//! `unsupported`. An app turns it on with
//! `teisync-sqlite-sys = { version = "…", features = ["cipher"] }` next to its `teisync` dependency; the Swift and
//! Kotlin engines are built with it.
//!
//! Every binary that links rusqlite must link this crate while the feature is on (`teisync-store` does, with
//! `use teisync_sqlite_sys as _`): `in_gecko` leaves the SQLite symbols to it.

#![no_std]

/// Whether this build links SQLite3 Multiple Ciphers (the `cipher` feature).
pub const CIPHER: bool = cfg!(feature = "cipher");

// With `cipher`, `libsqlite3-sys` is a dependency only for its `in_gecko` feature; reference it so it is linked.
#[cfg(feature = "cipher")]
use libsqlite3_sys as _;
