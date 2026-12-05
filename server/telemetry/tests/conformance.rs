//! The storage conformance suite through `MeteredStore`: the wrapper changes nothing but the metrics.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use teisync_storage::{SyncStore, conformance};
use teisync_storage_sqlite::SqliteStore;
use teisync_telemetry::{MeteredStore, metrics};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_metered_store_passes_the_conformance_suite() {
    let path = std::env::temp_dir().join(format!("teisync-metered-{}.db", uuid::Uuid::new_v4()));
    let store = MeteredStore::new(SqliteStore::open(&path).await.unwrap());
    store.migrate().await.unwrap();
    conformance::run_all(Arc::new(store)).await;
    let text = metrics().encode();
    assert!(text.contains("teisync_storage_seconds_count{op=\"commit\"}"), "{text}");
    assert!(text.contains("teisync_storage_errors_total{op=\"commit\",kind="), "failures are counted: {text}");
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
