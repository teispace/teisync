//! Indexes private spaces' sealed changes by blinded month at start (load by recency, design §6.3): a node without
//! this build accepted changes that carry a months index without writing their index rows, so a device couldn't take
//! back an old record from them. Runs once per start in the background, over each tenant's private spaces; a rolling
//! deploy's last start covers every change the old nodes took.

use std::sync::Arc;

use teisync_foundation::{SpaceId, TenantId};
use teisync_server_core::Server;
use teisync_storage::{SpaceMode, SyncStore};
use tracing::{info, warn};

/// Spaces read per page.
const SPACES_PAGE: u32 = 200;

/// Starts the back-fill in the background.
pub(crate) fn start<S: SyncStore>(server: Arc<Server<S>>, tenants: Vec<TenantId>) {
    tokio::spawn(async move {
        let mut added = 0;
        for t in tenants {
            match pass(&server, t).await {
                Ok(n) => added += n,
                Err(e) => warn!(tenant = %t, "months back-fill stopped early: {e}"),
            }
        }
        if added > 0 {
            info!(rows = added, "months back-fill indexed changes a node took without indexing");
        }
    });
}

/// One tenant's private spaces: the rows added.
async fn pass<S: SyncStore>(server: &Server<S>, t: TenantId) -> Result<u64, teisync_server_core::CoreError> {
    let (mut after, mut added): (Option<SpaceId>, u64) = (None, 0);
    loop {
        let page = server.store().spaces_page(t, after, SPACES_PAGE).await?;
        for space in page.iter().filter(|s| s.mode == SpaceMode::Private) {
            added += server.backfill_months(t, space).await?;
        }
        match page.last() {
            Some(last) if page.len() == SPACES_PAGE as usize => after = Some(last.id),
            _ => return Ok(added),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use teisync_client::{Envelope, Keyring as _, MemoryKeyring, seal};
    use teisync_crypto::keys::{DeviceKeys, EpochKey};
    use teisync_foundation::{
        ChangeId, CollectionId, DeviceId, DeviceSeq, FieldTag, Hlc, RecordId, Seq, SystemClock, Value,
    };
    use teisync_merge::{ChangeSet, Op};
    use teisync_schema::Schema;
    use teisync_storage::{BatchEntry, CommitBatch, Limit, NewChange, NewSpace, SpaceWrite as _};
    use teisync_storage_sqlite::SqliteStore;

    use super::*;

    const SCHEMA: &str = "version = 1\n[collections.ride]\nid = 1\nload = { instant_within = \"90d\", by = \"at\" }\n\
                          fields = { at = { tag = 1, type = \"i64\" } }\n";

    /// A change sealed by a device that loads rides by recency (its header names the ride's month), stored by a
    /// node that didn't index it: the back-fill does, and a private space's log is never pruned.
    #[tokio::test]
    async fn changes_a_node_took_without_their_months_get_indexed_and_private_logs_stay_whole() {
        let path = std::env::temp_dir().join(format!("teisync-months-{}.db", uuid::Uuid::new_v4()));
        let store = Arc::new(SqliteStore::open(&path).await.unwrap());
        store.migrate().await.unwrap();
        let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
        let server = Arc::new(Server::new(store.clone(), Some(schema.clone()), Arc::new(SystemClock)));
        let (t, s) = (TenantId::new_random(), SpaceId::new_v7(1));
        let new = NewSpace {
            account: None,
            capped: false,
            id: s,
            kind: "t".into(),
            mode: SpaceMode::Private,
            parent: None,
            created_ms: 1,
            members: vec![],
        };
        store.create_space(t, new).await.unwrap();

        let (dev, device) = (Arc::new(DeviceKeys::generate().unwrap()), DeviceId::new_random());
        let keys = MemoryKeyring::new(Some(dev.clone()));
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
        let stored = NewChange {
            change_id: sealed.header.change_id,
            device_id: device,
            device_seq: DeviceSeq(1),
            hlc: Hlc::new(1_000, 0),
            body: postcard::to_allocvec(&sealed).unwrap(),
            series: None,
            kv: None,
            months: Vec::new(),
        };
        let batch = CommitBatch { entries: vec![BatchEntry::Accept(stored)], ..CommitBatch::default() };
        store.begin_write(t, s).await.unwrap().commit(batch).await.unwrap();
        let buckets = [bucket];
        let by_month = || store.month_changes(t, s, &buckets, Seq::ZERO, Limit::rows(10));
        assert!(by_month().await.unwrap().changes.is_empty(), "the old node indexed nothing");

        assert_eq!(pass(&server, t).await.unwrap(), 1);
        assert_eq!(by_month().await.unwrap().changes.len(), 1);
        assert_eq!(pass(&server, t).await.unwrap(), 0, "once is enough");

        // Compaction never drops a private space's log: its records come back only from it.
        let info = store.space(t, s).await.unwrap().unwrap();
        assert_eq!(server.compact(t, &info, u64::MAX, 1_000).await.unwrap(), 0);
        assert_eq!(by_month().await.unwrap().changes.len(), 1);
        drop(server);
        drop(store);
        let _ = std::fs::remove_file(&path);
    }
}
