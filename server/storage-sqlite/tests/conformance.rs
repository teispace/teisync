//! The storage conformance suite against SQLite.

use std::sync::Arc;

use teisync_foundation::{ChangeId, SpaceId, TenantId};
use teisync_storage::{KnownOutcome, SyncStore, conformance};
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
    // The epoch row deleted after a restore: `migrate` makes one and marks the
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

/// Finding a large row costs as much as reading it, so records past the size asked for aren't looked at.
#[tokio::test]
async fn record_heads_stop_past_the_size_asked_for() {
    use teisync_foundation::{ChangeId, CollectionId, DeviceId, DeviceSeq, Hlc, RecordId, SpaceId, TenantId};
    use teisync_storage::{
        BatchEntry, CommitBatch, NewChange, NewSpace, RecordKey, RecordUpsert, SpaceMode, SpaceWrite,
    };

    let db = TempDb::new();
    let store = SqliteStore::open(&db.0).await.unwrap();
    store.migrate().await.unwrap();
    let (t, s) = (TenantId::new_random(), SpaceId::new_v7(1));
    let space = NewSpace {
        account: None,
        capped: false,
        id: s,
        kind: "notes".into(),
        mode: SpaceMode::Readable,
        parent: None,
        created_ms: 1,
        members: vec![],
    };
    store.create_space(t, space).await.unwrap();
    let keys: Vec<RecordKey> =
        (1..=10).map(|n| RecordKey { coll: CollectionId(1), rec: RecordId::from_bytes([n; 16]) }).collect();
    let change = NewChange {
        change_id: ChangeId::new_random(),
        device_id: DeviceId::new_random(),
        device_seq: DeviceSeq(1),
        hlc: Hlc::new(1, 0),
        body: vec![0],
        series: None,
        kv: None,
        months: vec![],
    };
    let record = |key: &RecordKey| RecordUpsert { key: *key, deleted: false, body: vec![1; 100], redirect_to: None };
    let batch = CommitBatch {
        entries: vec![BatchEntry::Accept(change)],
        records: keys.iter().map(record).collect(),
        ..CommitBatch::default()
    };
    store.begin_write(t, s).await.unwrap().commit(batch).await.unwrap();
    let mut w = store.begin_write(t, s).await.unwrap();
    for (most, n) in [(0, 1), (99, 1), (100, 2), (250, 3), (1_000, 10)] {
        assert_eq!(w.record_heads(&keys, most).await.unwrap().len(), n, "{most}");
    }
}

/// A refusal stored before the server kept messages, or by a node of the older build beside a newer one, reads as
/// its code alone.
#[tokio::test]
async fn refusals_of_the_older_build_have_no_message() {
    let db = TempDb::new();
    let store = SqliteStore::open(&db.0).await.unwrap();
    store.migrate().await.unwrap();
    drop(store);
    let (t, s) = (TenantId::new_random(), SpaceId::new_v7(1));
    let ids = [ChangeId::new_random(), ChangeId::new_random()];
    let old_node = |id: ChangeId, n: i64| {
        let conn = rusqlite::Connection::open(&db.0).unwrap();
        conn.execute(
            "INSERT INTO dedupe (tenant_id, space_id, change_id, device_id, device_seq, seq, rejected)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 'invalid')",
            rusqlite::params![t.as_bytes(), s.as_bytes(), id.as_bytes(), [7u8; 16], n],
        )
        .unwrap();
    };
    // The database as it was before the migration, with a refusal in it.
    let conn = rusqlite::Connection::open(&db.0).unwrap();
    conn.execute("ALTER TABLE dedupe DROP COLUMN message", []).unwrap();
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
    conn.pragma_update(None, "user_version", version - 1).unwrap();
    drop(conn);
    old_node(ids[0], 1);
    let store = SqliteStore::open(&db.0).await.unwrap();
    store.migrate().await.unwrap();
    // The older node writes on after it.
    old_node(ids[1], 2);
    let known = store.known_changes(t, s, &ids).await.unwrap();
    assert_eq!(known.len(), 2);
    for k in known {
        assert_eq!(k.outcome, KnownOutcome::Rejected { code: "invalid".into(), message: None });
    }
}
