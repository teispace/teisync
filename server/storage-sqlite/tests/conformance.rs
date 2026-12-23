//! The storage conformance suite against SQLite.

use std::sync::Arc;

use teisync_storage::{SyncStore, conformance};
use teisync_storage_sqlite::SqliteStore;

/// A database file in the temp dir, removed (with its WAL files) on drop.
struct TempDb(std::path::PathBuf);

impl TempDb {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("teisync-storage-{}.db", uuid::Uuid::new_v4())))
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.0.clone().into_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

// No `conformance::deadlock_loser_runs_again` here: SQLite runs one write transaction at a time, so two can't take
// row locks in opposite orders and deadlock; a busy database waits (`busy_timeout`) instead.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_passes_the_conformance_suite() {
    let db = TempDb::new();
    let store = SqliteStore::open(&db.0).await.unwrap();
    store.migrate().await.unwrap();
    store.migrate().await.unwrap(); // idempotent
    conformance::run_all(Arc::new(store)).await;
}

#[tokio::test]
async fn sqlite_backend_epoch_survives_reopen() {
    let db = TempDb::new();
    let first = SqliteStore::open(&db.0).await.unwrap();
    first.migrate().await.unwrap();
    let epoch = first.backend_epoch().await.unwrap();
    drop(first);
    let reopened = SqliteStore::open(&db.0).await.unwrap();
    assert_eq!(reopened.backend_epoch().await.unwrap(), epoch);
    let again = SqliteStore::open(&db.0).await.unwrap();
    conformance::backend_epoch_is_stable(&reopened, &again).await;
    conformance::restore_marks_device_seqs(&again).await;
    // The epoch row deleted after a restore (as `deploy/pitr.sh` does): `migrate` makes one and marks the
    // sequences.
    drop((reopened, again));
    let conn = rusqlite::Connection::open(&db.0).unwrap();
    conn.execute("UPDATE device_seqs SET restored = 0", []).unwrap();
    conn.execute("DELETE FROM meta WHERE key IN ('backend_epoch', 'restored_ms')", []).unwrap();
    drop(conn);
    let restored = SqliteStore::open(&db.0).await.unwrap();
    restored.migrate().await.unwrap();
    assert_ne!(restored.backend_epoch().await.unwrap(), epoch);
    let marked: i64 = rusqlite::Connection::open(&db.0)
        .unwrap()
        .query_row("SELECT count(*) FROM device_seqs WHERE restored = 0", [], |r| r.get(0))
        .unwrap();
    assert_eq!(marked, 0, "every sequence is marked");
}
