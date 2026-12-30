//! Indexes private spaces' sealed changes by blinded month (load by recency, design §6.3): a node without this build
//! accepted changes that carry a months index without writing their index rows, so a device couldn't take back an old
//! record from them.
//!
//! Each space keeps a mark, the seq up to which its log has been read for this (`SyncStore::index_months`). A pass, at
//! start and then every hour, reads only what came after it, and nothing in a space whose head is at its mark. So each
//! change is read once, however often nodes restart; a pass cut short goes on from the last page it finished; and what
//! an old node still takes during a rolling deploy lands above the mark, for a later pass. Every node may run it: when
//! two read the same page, one moves the mark and the other leaves the space to it.

use std::sync::Arc;
use std::time::Duration;

use teisync_foundation::{SpaceId, TenantId};
use teisync_server_core::Server;
use teisync_storage::SyncStore;
use tracing::{info, warn};

/// How often a pass runs: how late, at most, a change an old node took after this node's start gets indexed.
const EVERY: Duration = Duration::from_secs(3600);
/// Spaces read per page.
const SPACES_PAGE: u32 = 200;
/// Changes read per step; the mark moves after each.
const CHANGES_PAGE: u32 = 500;

/// Starts the back-fill in the background.
pub(crate) fn start<S: SyncStore>(server: Arc<Server<S>>, tenants: Vec<TenantId>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let mut done = Done::default();
            for &t in &tenants {
                if let Err(e) = pass(&server, t, &mut done).await {
                    warn!(tenant = %t, "months back-fill stopped early, going on next pass: {e}");
                }
            }
            if done.added > 0 {
                info!(
                    rows = done.added,
                    read = done.read,
                    "months back-fill indexed changes a node took without indexing"
                );
            }
        }
    });
}

/// What a pass did.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Done {
    /// Changes read from the logs.
    read: u64,
    /// Index rows added.
    added: u64,
}

/// One tenant's private spaces, each from its mark to its head. A space that fails is left for the next pass.
async fn pass<S: SyncStore>(
    server: &Server<S>,
    t: TenantId,
    done: &mut Done,
) -> Result<(), teisync_server_core::CoreError> {
    let mut after: Option<SpaceId> = None;
    loop {
        let page = server.store().months_behind(t, after, SPACES_PAGE).await?;
        let more = page.len() == SPACES_PAGE as usize;
        after = page.last().map(|b| b.space.id);
        for behind in page {
            let mut next = Some(behind);
            while let Some(b) = next.take() {
                match server.backfill_months(t, &b, CHANGES_PAGE).await {
                    Ok(step) => {
                        done.read += step.read;
                        done.added += step.added;
                        next = step.next;
                    }
                    Err(e) => warn!(tenant = %t, space = %b.space.id, "months back-fill of a space failed: {e}"),
                }
            }
        }
        if !more {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use teisync_client::{Envelope, Keyring as _, MemoryKeyring, seal};
    use teisync_crypto::keys::{DeviceKeys, EpochKey};
    use teisync_foundation::{
        ChangeId, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SystemClock, Value,
    };
    use teisync_merge::{ChangeSet, Op};
    use teisync_schema::Schema;
    use teisync_storage::{
        BatchEntry, CommitBatch, Limit, MonthsBehind, NewChange, NewSpace, SpaceMode, SpaceWrite as _,
    };
    use teisync_storage_sqlite::SqliteStore;

    use super::*;

    const SCHEMA: &str = "version = 1\n[collections.ride]\nid = 1\nload = { instant_within = \"90d\", by = \"at\" }\n\
                          fields = { at = { tag = 1, type = \"i64\" } }\n";

    /// A server with one private space, and a change sealed for it by a device that loads rides by recency (its header
    /// names the ride's month).
    struct Rig {
        store: Arc<SqliteStore>,
        server: Arc<Server<SqliteStore>>,
        t: TenantId,
        s: SpaceId,
        device: DeviceId,
        /// The device's last sequence here.
        last: u64,
        body: Vec<u8>,
        bucket: [u8; 16],
        path: PathBuf,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    impl Rig {
        async fn new() -> Self {
            let path = std::env::temp_dir().join(format!("teisync-months-{}.db", uuid::Uuid::new_v4()));
            let store = Arc::new(SqliteStore::open(&path).await.unwrap());
            store.migrate().await.unwrap();
            let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
            let server = Arc::new(Server::new(store.clone(), Some(schema.clone()), Arc::new(SystemClock)));
            let (t, s, device) = (TenantId::new_random(), SpaceId::new_v7(1), DeviceId::new_random());
            let keys = MemoryKeyring::new(Some(Arc::new(DeviceKeys::generate().unwrap())));
            keys.set_private(s);
            keys.add_epoch(EpochKey::generate(s, 1).unwrap());
            let ride = RecordId::new_v7(1_709_251_200_000);
            let cs = ChangeSet {
                change_id: ChangeId::new_random(),
                space_id: s,
                device_id: device,
                device_seq: DeviceSeq(1),
                base_seq: Seq(0),
                hlc: Hlc::new(1_000, 0),
                schema: 1,
                mutation: None,
                ops: vec![Op::Create { coll: CollectionId(1), rec: ride, fields: vec![(FieldTag(1), Value::I64(5))] }],
            };
            let Envelope::Sealed(sealed) = seal(cs, &keys, &schema).unwrap() else { panic!("private") };
            let bucket = keys.current(s).unwrap().blind_month(ride.created_month().unwrap());
            assert_eq!(Envelope::Sealed(sealed.clone()).months_index().unwrap(), Some(BTreeSet::from([bucket])));
            let body = postcard::to_allocvec(&sealed).unwrap();
            let rig = Self { store, server, t, s, device, last: 0, body, bucket, path };
            rig.create_space(1).await;
            rig
        }

        async fn create_space(&self, created_ms: i64) {
            let new = NewSpace {
                account: None,
                capped: false,
                id: self.s,
                kind: "t".into(),
                mode: SpaceMode::Private,
                parent: None,
                created_ms,
                members: vec![],
            };
            self.store.create_space(self.t, new).await.unwrap();
        }

        /// Stores `n` changes that carry a months index, as a node without this build does: without index rows.
        async fn old_node_takes(&mut self, n: u64) {
            let entries = (self.last + 1..=self.last + n)
                .map(|seq| {
                    BatchEntry::Accept(NewChange {
                        change_id: ChangeId::new_random(),
                        device_id: self.device,
                        device_seq: DeviceSeq(seq),
                        hlc: Hlc::new(1_000, 0),
                        body: self.body.clone(),
                        series: None,
                        kv: None,
                        months: Vec::new(),
                    })
                })
                .collect();
            let w = self.store.begin_write(self.t, self.s).await.unwrap();
            w.commit(CommitBatch { entries, ..CommitBatch::default() }).await.unwrap();
            self.last += n;
        }

        /// How many changes a fetch of the ride's month finds.
        async fn found(&self) -> usize {
            let buckets = [self.bucket];
            let page = self.store.month_changes(self.t, self.s, &buckets, Seq::ZERO, Limit::rows(10_000));
            page.await.unwrap().changes.len()
        }

        async fn pass(&self) -> Done {
            let mut done = Done::default();
            pass(&self.server, self.t, &mut done).await.unwrap();
            done
        }

        async fn behind(&self) -> MonthsBehind {
            self.store.months_behind(self.t, None, 10).await.unwrap().remove(0)
        }
    }

    #[tokio::test]
    async fn changes_a_node_took_without_their_months_get_indexed_and_private_logs_stay_whole() {
        let mut rig = Rig::new().await;
        rig.old_node_takes(1).await;
        assert_eq!(rig.found().await, 0, "the old node indexed nothing");
        assert_eq!(rig.pass().await, Done { read: 1, added: 1 });
        assert_eq!(rig.found().await, 1);

        // Compaction never drops a private space's log: its records come back only from it.
        let info = rig.store.space(rig.t, rig.s).await.unwrap().unwrap();
        assert_eq!(rig.server.compact(rig.t, &info, u64::MAX, 1_000).await.unwrap(), 0);
        assert_eq!(rig.found().await, 1);
    }

    /// A later pass (a restart, or the next hour's) reads nothing it has read, and still finds what an old node takes
    /// after the mark.
    #[tokio::test]
    async fn a_later_pass_reads_only_what_came_after_the_mark() {
        let mut rig = Rig::new().await;
        assert_eq!(rig.pass().await, Done::default(), "an empty space has nothing to read");
        rig.old_node_takes(3).await;
        assert_eq!(rig.pass().await, Done { read: 3, added: 3 });
        assert_eq!(rig.pass().await, Done::default(), "no change is read twice");
        rig.old_node_takes(2).await;
        assert_eq!(rig.pass().await, Done { read: 2, added: 2 });
        assert_eq!(rig.found().await, 5);
        assert_eq!(rig.pass().await, Done::default());
    }

    /// A pass cut short after a step goes on from there, and one whose step was lost before its commit reads it again.
    #[tokio::test]
    async fn an_interrupted_pass_resumes_where_it_stopped() {
        let mut rig = Rig::new().await;
        let total = u64::from(CHANGES_PAGE) + 5;
        rig.old_node_takes(total).await;
        let step = rig.server.backfill_months(rig.t, &rig.behind().await, 100).await.unwrap();
        assert_eq!((step.read, step.added), (100, 100));
        assert_eq!(step.next.map(|b| b.indexed), Some(Seq(100)));
        // The process stops here: the next start knows only what is stored.
        assert_eq!(rig.behind().await.indexed, Seq(100));
        assert_eq!(rig.pass().await, Done { read: total - 100, added: total - 100 }, "over more than one page");
        assert_eq!(rig.found().await as u64, total);
    }

    /// Two nodes that start together read from the same mark: one moves it, the other writes nothing and stops.
    #[tokio::test]
    async fn of_two_nodes_at_one_mark_one_goes_on() {
        let mut rig = Rig::new().await;
        rig.old_node_takes(5).await;
        let behind = rig.behind().await;
        let first = rig.server.backfill_months(rig.t, &behind, 2).await.unwrap();
        assert_eq!((first.added, first.next.is_some()), (2, true));
        let second = rig.server.backfill_months(rig.t, &behind, 5).await.unwrap();
        assert_eq!((second.read, second.added, second.next), (5, 0, None));
        assert_eq!(rig.behind().await.indexed, Seq(2), "the slower node didn't move it");
        assert_eq!(rig.pass().await, Done { read: 3, added: 3 });
        assert_eq!(rig.found().await, 5);
    }

    /// A space deleted and made anew under its id between a step's read and its write starts from no mark.
    #[tokio::test]
    async fn a_space_made_anew_is_read_from_its_start() {
        let mut rig = Rig::new().await;
        rig.old_node_takes(3).await;
        let behind = rig.behind().await;
        rig.store.space_delete(rig.t, rig.s, vec![]).await.unwrap();
        rig.create_space(2).await;
        rig.last = 0;
        rig.old_node_takes(4).await;
        let stale = rig.server.backfill_months(rig.t, &behind, 3).await.unwrap();
        assert_eq!((stale.added, stale.next), (0, None));
        assert_eq!(rig.pass().await, Done { read: 4, added: 4 });
        assert_eq!(rig.found().await, 4);
    }
}
