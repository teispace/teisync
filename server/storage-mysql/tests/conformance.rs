//! The storage conformance suite against MySQL. Runs when `TEISYNC_TEST_MYSQL` holds a connection URL, for
//! example `mysql://root:my@127.0.0.1:53306/teisync`; otherwise it prints a note and passes.
//!
//! Every check uses fresh random tenants, so the suite can run again on the same database.

use std::sync::Arc;

use mysql_async::prelude::Queryable;
use teisync_foundation::{AccountId, SpaceId, TenantId};
use teisync_storage::conformance::LockHolder;
use teisync_storage::{SyncStore, conformance};
use teisync_storage_mysql::MyStore;

fn url() -> Option<String> {
    let url = std::env::var("TEISYNC_TEST_MYSQL").ok().filter(|u| !u.is_empty());
    if url.is_none() {
        eprintln!("skipped: set TEISYNC_TEST_MYSQL to a MySQL URL to run the MySQL conformance suite");
    }
    url
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mysql_passes_the_conformance_suite() {
    let Some(url) = url() else { return };
    let store = MyStore::connect(&url, 8).unwrap();
    store.migrate().await.unwrap();
    store.migrate().await.unwrap(); // idempotent
    conformance::run_all(Arc::new(store)).await;
}

/// A page's byte limit bounds what the database sends for it, counted on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mysql_sends_only_the_rows_a_page_holds() {
    let Some(url) = url() else { return };
    let host = url.rsplit('@').next().and_then(|u| u.split('/').next()).unwrap();
    let relay = conformance::Relay::to(host);
    let store = MyStore::connect(&url.replace(host, &relay.addr), 2).unwrap();
    store.migrate().await.unwrap();
    conformance::pages_of_large_rows(&store, Some(&relay)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mysql_backend_epoch_survives_reopen() {
    let Some(url) = url() else { return };
    let first = MyStore::connect(&url, 2).unwrap();
    first.migrate().await.unwrap();
    let reopened = MyStore::connect(&url, 2).unwrap();
    conformance::backend_epoch_is_stable(&first, &reopened).await;
    conformance::restore_marks_device_seqs(&first).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mysql_migrations_race_safely() {
    let Some(url) = url() else { return };
    let (a, b) = (MyStore::connect(&url, 1).unwrap(), MyStore::connect(&url, 1).unwrap());
    let (ra, rb) = tokio::join!(a.migrate(), b.migrate());
    ra.unwrap();
    rb.unwrap();
    assert_eq!(a.backend_epoch().await.unwrap(), b.backend_epoch().await.unwrap());
}

/// A transaction on its own connection, for [`conformance::deadlock_loser_runs_again`].
struct Holder(mysql_async::Conn);

#[allow(clippy::unwrap_used)] // test code: a failed step fails the check
impl LockHolder for Holder {
    async fn lock_account(&mut self, t: TenantId, a: AccountId) {
        // Read committed, as the store's writes: no gap locks that could catch other checks' rows.
        self.0.query_drop("SET TRANSACTION ISOLATION LEVEL READ COMMITTED").await.unwrap();
        self.0.query_drop("START TRANSACTION").await.unwrap();
        let upsert = "INSERT INTO account_usage (tenant_id, account_id, item, used) VALUES (?, ?, -1, 0)
                      ON DUPLICATE KEY UPDATE used = used";
        self.0.exec_drop(upsert, (t.as_bytes().to_vec(), a.as_bytes().to_vec())).await.unwrap();
        // InnoDB rolls back the side of a deadlock that wrote less: this one writes more than the move has.
        for _ in 0..16 {
            let other = AccountId::new_random();
            self.0.exec_drop(upsert, (t.as_bytes().to_vec(), other.as_bytes().to_vec())).await.unwrap();
        }
    }

    async fn blocks_another(&mut self) -> bool {
        let n: Option<i64> = self
            .0
            .query_first(
                "SELECT COUNT(*) FROM performance_schema.data_lock_waits
                 WHERE BLOCKING_ENGINE_TRANSACTION_ID =
                   (SELECT trx_id FROM information_schema.innodb_trx WHERE trx_mysql_thread_id = CONNECTION_ID())",
            )
            .await
            .unwrap();
        n.unwrap_or(0) > 0
    }

    async fn lock_space_and_commit(&mut self, t: TenantId, s: SpaceId) -> Result<(), String> {
        self.0
            .exec_drop(
                "SELECT 1 FROM spaces WHERE tenant_id = ? AND space_id = ? FOR UPDATE",
                (t.as_bytes().to_vec(), s.as_bytes().to_vec()),
            )
            .await
            .map_err(|e| e.to_string())?;
        self.0.query_drop("COMMIT").await.map_err(|e| e.to_string())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mysql_runs_a_deadlock_loser_again() {
    let Some(url) = url() else { return };
    let store = MyStore::connect(&url, 2).unwrap();
    store.migrate().await.unwrap();
    let holder = Holder(mysql_async::Conn::from_url(url.as_str()).await.unwrap());
    conformance::deadlock_loser_runs_again(Arc::new(store), holder).await;
}
