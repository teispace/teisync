//! The storage conformance suite against Postgres. Runs when `TEISYNC_TEST_PG` holds a connection URL, for
//! example `postgres://postgres:pg@localhost:55432/postgres`; otherwise it prints a note and passes.
//!
//! Every check uses fresh random tenants, so the suite can run again on the same database.

use std::sync::Arc;

use teisync_storage::{SyncStore, conformance};
use teisync_storage_postgres::PgStore;

fn url() -> Option<String> {
    let url = std::env::var("TEISYNC_TEST_PG").ok().filter(|u| !u.is_empty());
    if url.is_none() {
        eprintln!("skipped: set TEISYNC_TEST_PG to a Postgres URL to run the Postgres conformance suite");
    }
    url
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_passes_the_conformance_suite() {
    let Some(url) = url() else { return };
    let store = PgStore::connect(&url, 8).unwrap();
    store.migrate().await.unwrap();
    store.migrate().await.unwrap(); // idempotent
    conformance::run_all(Arc::new(store)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_backend_epoch_survives_reopen() {
    let Some(url) = url() else { return };
    let first = PgStore::connect(&url, 2).unwrap();
    first.migrate().await.unwrap();
    let reopened = PgStore::connect(&url, 2).unwrap();
    conformance::backend_epoch_is_stable(&first, &reopened).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_migrations_race_safely() {
    let Some(url) = url() else { return };
    let (a, b) = (PgStore::connect(&url, 1).unwrap(), PgStore::connect(&url, 1).unwrap());
    let (ra, rb) = tokio::join!(a.migrate(), b.migrate());
    ra.unwrap();
    rb.unwrap();
    assert_eq!(a.backend_epoch().await.unwrap(), b.backend_epoch().await.unwrap());
}
