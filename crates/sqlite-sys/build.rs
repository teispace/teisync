//! With the `cipher` feature, compiles the SQLite3 Multiple Ciphers amalgamation (vendored byte for byte by
//! `sqlite3mc-src`) into a static library that this crate links. `libsqlite3-sys` is built with `in_gecko` then, so
//! it neither compiles nor links a SQLite of its own, and these are the only SQLite symbols in the binary. Without
//! the feature it does nothing.

#![allow(clippy::print_stdout)] // cargo reads build script instructions from stdout

#[cfg_attr(not(feature = "cipher"), allow(clippy::unnecessary_wraps))] // nothing to build without it
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(feature = "cipher")]
    sqlite3mc::build()?;
    Ok(())
}

#[cfg(feature = "cipher")]
mod sqlite3mc {
    use std::env;
    use std::error::Error;

    pub(crate) fn build() -> Result<(), Box<dyn Error>> {
        let dir = sqlite3mc_src::source_dir();
        let source = dir.join(sqlite3mc_src::SOURCE_FILE);
        println!("cargo:rerun-if-changed={}", source.display());
        println!("cargo:rerun-if-changed={}", dir.join(sqlite3mc_src::HEADER_FILE).display());
        let target_os = env::var("CARGO_CFG_TARGET_OS")?;

        let mut cc = cc::Build::new();
        cc.file(&source).include(dir).warnings(false);
        // The options rusqlite's `bundled` build compiles SQLite with, so the store runs on the same SQLite with or
        // without the codec, less what nothing in teisync uses (#207, sizes of the compressed Android library):
        // - FTS3/FTS4 (search is FTS5, design §14), R*Tree and `soundex()`: about 75 KB.
        // - Loadable extensions, STAT4 statistics (the planner reads them only after an `ANALYZE`, which teisync never
        //   runs), the column metadata API, the deprecated API and shared-cache mode: about 25 KB. rusqlite calls
        //   none of them with the features teisync turns on.
        // `dbstat` stays: the SQLite storage backend reads table sizes from it.
        for (name, value) in [
            ("SQLITE_CORE", None),
            ("SQLITE_DEFAULT_FOREIGN_KEYS", Some("1")),
            ("SQLITE_ENABLE_API_ARMOR", None),
            ("SQLITE_ENABLE_DBSTAT_VTAB", None),
            ("SQLITE_ENABLE_FTS5", None),
            ("SQLITE_ENABLE_JSON1", None),
            ("SQLITE_OMIT_LOAD_EXTENSION", None),
            ("SQLITE_OMIT_DEPRECATED", None),
            ("SQLITE_OMIT_SHARED_CACHE", None),
            ("SQLITE_THREADSAFE", Some("1")),
            ("SQLITE_USE_URI", None),
            ("HAVE_USLEEP", Some("1")),
            ("HAVE_ISNAN", None),
            ("_POSIX_THREAD_SAFE_FUNCTIONS", None),
        ] {
            cc.define(name, value);
        }
        if target_os != "windows" {
            cc.define("HAVE_LOCALTIME_R", None);
        }
        // The codec covers the database and its WAL, not temporary files: temporary tables, sorts and indexes always
        // stay in memory (3: `PRAGMA temp_store = FILE` can't move them to a plaintext file).
        cc.define("SQLITE_TEMP_STORE", Some("3"));
        // Only SQLCipher's scheme (design §7.5), as the default; the other schemes would only add size.
        for scheme in ["AES_128_CBC", "AES_256_CBC", "CHACHA20", "RC4", "ASCON128", "AEGIS", "AES256GCM"] {
            cc.define(&format!("HAVE_CIPHER_{scheme}"), Some("0"));
        }
        cc.define("HAVE_CIPHER_SQLCIPHER", Some("1"));
        cc.define("CODEC_TYPE", Some("CODEC_TYPE_SQLCIPHER"));
        cc.define("SQLCIPHER_VERSION_DEFAULT", Some("SQLCIPHER_VERSION_4"));
        cc.try_compile("teisync_sqlite3mc")?;
        Ok(())
    }
}
