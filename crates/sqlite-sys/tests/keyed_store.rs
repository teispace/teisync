//! A real keyed store on SQLite3 Multiple Ciphers (run with `--features cipher`): the file is encrypted from its first
//! page in SQLCipher v4's scheme, reopens with the same key and device id, and refuses a wrong key or a plaintext
//! file. An unkeyed store is still a plain SQLite file.
#![cfg(feature = "cipher")]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::Connection;
use teisync_foundation::{ErrorKind, SpaceId, SystemClock};
use teisync_schema::Schema;
use teisync_store::{Store, StoreError, StoreKey};

const KEY: [u8; 32] = [0x5a; 32];
const MARKER: &str = "teisync-plaintext-marker";

fn schema() -> Arc<Schema> {
    Arc::new(Schema::from_toml("version = 1").unwrap())
}

/// A fresh directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("teisync-sqlite3mc-{}", SpaceId::new_v7(0)));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(key: &[u8; 32]) -> String {
    use std::fmt::Write;
    key.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

/// Opens `path` with rusqlite alone, keyed as SQLCipher v4 with the raw key, outside the store.
fn sqlcipher_v4(path: &Path, key: &[u8; 32]) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(&format!("PRAGMA cipher = 'sqlcipher'; PRAGMA legacy = 4; PRAGMA key = \"x'{}'\";", hex(key)))
        .unwrap();
    conn
}

#[test]
fn the_linked_sqlite_is_sqlite3mc_in_sqlcipher_v4_mode() {
    const { assert!(teisync_sqlite_sys::CIPHER) };
    let conn = Connection::open_in_memory().unwrap();
    let cipher: String = conn.query_row("PRAGMA cipher", [], |r| r.get(0)).unwrap();
    assert_eq!(cipher, "sqlcipher");
    let version: String = conn.query_row("SELECT sqlite3mc_version()", [], |r| r.get(0)).unwrap();
    assert!(version.starts_with("SQLite3 Multiple Ciphers"), "{version}");
    // Temporary data never reaches a plaintext file, whatever `PRAGMA temp_store` says.
    let options: Vec<String> = conn
        .prepare("PRAGMA compile_options")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(options.iter().any(|o| o == "TEMP_STORE=3"), "{options:?}");
}

#[test]
fn a_keyed_store_is_encrypted_and_reopens_with_its_key() {
    let dir = Dir::new();
    let path = dir.file("store.db");
    let key = StoreKey::from_bytes(KEY);

    let device = Store::open_keyed(&path, &key, schema(), Arc::new(SystemClock)).unwrap().device_id();
    // A row of our own, through a second keyed connection, so the file holds a known plaintext.
    let conn = sqlcipher_v4(&path, &KEY);
    conn.execute_batch(&format!("CREATE TABLE probe (v TEXT); INSERT INTO probe VALUES ('{MARKER}');")).unwrap();
    let journal: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
    assert_eq!(journal, "wal");
    drop(conn);

    // Encrypted from the first page: no SQLite header (SQLCipher v4 starts with the salt) and no plaintext.
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.len() >= 4096, "{}", bytes.len());
    assert!(!bytes.starts_with(b"SQLite format 3\0"));
    assert!(!bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));

    // The same key reopens it, with the same device id and the row.
    let store = Store::open_keyed(&path, &key, schema(), Arc::new(SystemClock)).unwrap();
    assert_eq!(store.device_id(), device);
    drop(store);
    let conn = sqlcipher_v4(&path, &KEY);
    let v: String = conn.query_row("SELECT v FROM probe", [], |r| r.get(0)).unwrap();
    assert_eq!(v, MARKER);
    let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
    assert_eq!(page_size, 4096);
}

#[test]
fn a_wrong_key_or_no_key_does_not_open_it() {
    let dir = Dir::new();
    let path = dir.file("store.db");
    drop(Store::open_keyed(&path, &StoreKey::from_bytes(KEY), schema(), Arc::new(SystemClock)).unwrap());

    let wrong = StoreKey::from_bytes([0xa5; 32]);
    let err = Store::open_keyed(&path, &wrong, schema(), Arc::new(SystemClock)).unwrap_err();
    assert!(matches!(err, StoreError::WrongKey), "{err}");
    assert_eq!(err.kind(), ErrorKind::Invalid);
    for shown in [err.to_string(), format!("{err:?}")] {
        assert!(!shown.to_lowercase().contains("a5a5"), "{shown}");
        assert!(!shown.to_lowercase().contains("5a5a"), "{shown}");
    }
    assert!(Store::open(&path, schema(), Arc::new(SystemClock)).is_err());
}

#[test]
fn a_plaintext_store_refuses_a_key_and_stays_plain() {
    let dir = Dir::new();
    let path = dir.file("store.db");
    // Without a key, the codec build writes a plain SQLite file, as the plain build does.
    let device = Store::open(&path, schema(), Arc::new(SystemClock)).unwrap().device_id();
    assert!(std::fs::read(&path).unwrap().starts_with(b"SQLite format 3\0"));

    let err = Store::open_keyed(&path, &StoreKey::from_bytes(KEY), schema(), Arc::new(SystemClock)).unwrap_err();
    assert!(matches!(err, StoreError::WrongKey), "{err}");
    // The failed open changed nothing.
    let store = Store::open(&path, schema(), Arc::new(SystemClock)).unwrap();
    assert_eq!(store.device_id(), device);
}

#[test]
fn the_search_index_is_inside_the_encrypted_file() {
    let dir = Dir::new();
    let path = dir.file("store.db");
    let key = StoreKey::from_bytes(KEY);
    let notes = Arc::new(
        Schema::from_toml(
            "version = 1\n[collections.note]\nid = 1\nfields = { title = { tag = 1, type = \"text\" } }\nfts = [\"title\"]",
        )
        .unwrap(),
    );
    let mut store = Store::open_keyed(&path, &key, notes.clone(), Arc::new(SystemClock)).unwrap();
    let space = store.create_local_space("notes").unwrap();
    let (id, _) = store.write(space, |w| w.create("note", [("title", MARKER.into())])).unwrap();
    let hits = store.search(None, "note", "plaintext", 0, None).unwrap();
    assert_eq!(hits.iter().map(|h| h.id).collect::<Vec<_>>(), vec![id], "FTS5 runs on SQLite3 Multiple Ciphers");
    drop(store);

    // Neither the record nor its index terms are readable in the file or its log.
    for suffix in ["", "-wal"] {
        let mut f = path.clone().into_os_string();
        f.push(suffix);
        if let Ok(bytes) = std::fs::read(&f) {
            assert!(!bytes.windows(b"plaintext".len()).any(|w| w == b"plaintext"), "{suffix}");
        }
    }
    let store = Store::open_keyed(&path, &key, notes, Arc::new(SystemClock)).unwrap();
    assert_eq!(store.search(Some(space), "note", "marker ", 0, None).unwrap().len(), 1);
}
