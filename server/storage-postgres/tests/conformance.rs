//! The storage conformance suite against Postgres. Runs when `TEISYNC_TEST_PG` holds a connection URL, for
//! example `postgres://postgres:pg@localhost:55432/postgres`; otherwise it prints a note and passes.
//!
//! Every check uses fresh random tenants, so the suite can run again on the same database.

use std::sync::Arc;

use teisync_foundation::{AccountId, SpaceId, TenantId};
use teisync_storage::conformance::LockHolder;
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

    // Limits again with plans Postgres picks only now and then: joins as nested loops that run a subquery again for
    // each row. After the first run, as leases of notifications and files take every tenant's.
    let store = PgStore::connect(&format!("{url}?options={NESTED_LOOPS}"), 2).unwrap();
    conformance::leases_keep_to_their_limit(&store).await;
    conformance::outbox_redo_and_discard(&store).await;
}

const NESTED_LOOPS: &str = "-c%20enable_hashjoin%3Doff%20-c%20enable_mergejoin%3Doff%20-c%20enable_hashagg%3Doff\
    %20-c%20enable_sort%3Doff%20-c%20enable_material%3Doff";

/// A page's byte limit bounds what the database sends for it, counted on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_sends_only_the_rows_a_page_holds() {
    let Some(url) = url() else { return };
    let host = url.rsplit('@').next().and_then(|u| u.split('/').next()).unwrap();
    let relay = conformance::Relay::to(host);
    let store = PgStore::connect(&url.replace(host, &relay.addr), 2).unwrap();
    store.migrate().await.unwrap();
    conformance::pages_of_large_rows(&store, Some(&relay)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_backend_epoch_survives_reopen() {
    let Some(url) = url() else { return };
    let first = PgStore::connect(&url, 2).unwrap();
    first.migrate().await.unwrap();
    let reopened = PgStore::connect(&url, 2).unwrap();
    conformance::backend_epoch_is_stable(&first, &reopened).await;
    conformance::restore_marks_device_seqs(&first).await;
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

/// A transaction on its own connection, for [`conformance::deadlock_loser_runs_again`].
struct Holder(tokio_postgres::Client);

#[allow(clippy::unwrap_used)] // test code: a failed step fails the check
impl LockHolder for Holder {
    async fn lock_account(&mut self, t: TenantId, a: AccountId) {
        self.0.batch_execute("BEGIN").await.unwrap();
        self.0
            .execute(
                "INSERT INTO account_usage (tenant_id, account_id, item, used) VALUES ($1, $2, -1, 0)
                 ON CONFLICT (tenant_id, account_id, item) DO UPDATE SET used = account_usage.used",
                &[&&t.as_bytes()[..], &&a.as_bytes()[..]],
            )
            .await
            .unwrap();
    }

    async fn blocks_another(&mut self) -> bool {
        self.0
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn lock_space_and_commit(&mut self, t: TenantId, s: SpaceId) -> Result<(), String> {
        // Postgres rolls back the side of a deadlock whose `deadlock_timeout` runs out first: the move, which waited
        // first.
        self.0
            .execute(
                "SELECT 1 FROM spaces WHERE tenant_id = $1 AND space_id = $2 FOR UPDATE",
                &[&&t.as_bytes()[..], &&s.as_bytes()[..]],
            )
            .await
            .map_err(|e| e.to_string())?;
        self.0.batch_execute("COMMIT").await.map_err(|e| e.to_string())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_runs_a_deadlock_loser_again() {
    let Some(url) = url() else { return };
    let store = PgStore::connect(&url, 2).unwrap();
    store.migrate().await.unwrap();
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(connection);
    conformance::deadlock_loser_runs_again(Arc::new(store), Holder(client)).await;
}
