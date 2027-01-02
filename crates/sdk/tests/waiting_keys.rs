//! A key that had waited for another opens as the client does, and the changes that waited for it with it, offline too.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use teisync::{BoxFuture, Client, Config, Link, Schema, Seq, SpaceId, Transport, Value};
use teisync_client::{Keyring, StoreKeyring, seal};
use teisync_crypto::keys::AccountKeys;
use teisync_crypto::wrap::Recipient;
use teisync_foundation::{ChangeId, CollectionId, DeviceSeq, FieldTag, Hlc, RecordId, SystemClock};
use teisync_merge::{ChangeSet, Op};
use teisync_store::{Quarantined, Store};

const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
fields = { body = { tag = 1, type = "text" } }
"#;

struct Offline;

impl Transport for Offline {
    fn connect(&self) -> BoxFuture<'_, std::io::Result<Link>> {
        Box::pin(async { Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "offline")) })
    }
}

fn schema() -> Arc<Schema> {
    Arc::new(Schema::from_toml(SCHEMA).unwrap())
}

fn device(path: &Path, account: &Arc<AccountKeys>) -> (Store, StoreKeyring) {
    let mut store = Store::open(path, schema(), Arc::new(SystemClock)).unwrap();
    let ring = StoreKeyring::open(&mut store, account.clone()).unwrap();
    (store, ring)
}

fn read(store: &mut Store, ring: &StoreKeyring, space: SpaceId, log: &[Vec<u8>]) {
    let at = ring.key_cursor(space).unwrap().0;
    for (seq, e) in (1..).zip(log).skip(usize::try_from(at).unwrap()) {
        ring.receive(store, space, Seq(seq), e).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_waited_for_a_waiting_key_opens_at_the_start_offline() {
    let dir = std::env::temp_dir().join(format!("teisync-waiting-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let account = Arc::new(AccountKeys::generate().unwrap());
    let (mut ps, phone) = device(&dir.join("phone"), &account);
    let (mut ts, tablet) = device(&dir.join("tablet"), &account);
    let space = SpaceId::from_bytes([1; 16]);
    // The account's box key moved and the space went on to an epoch whose key waits for it on the tablet.
    let mut log = phone.create_events(space, 1).unwrap();
    log.push(phone.device_event(1).unwrap());
    read(&mut ps, &phone, space, &log);
    let (id, public) = tablet.cert(1).verify().unwrap();
    phone.rotate_box(&mut ps, &[(id, Recipient { boxk: public.boxk, pq: public.pq })]).unwrap();
    log.extend(phone.rekey_events(space).unwrap().unwrap());
    read(&mut ps, &phone, space, &log);
    read(&mut ts, &tablet, space, &log);
    let rec = RecordId::new_v7(1);
    let change = ChangeSet {
        change_id: ChangeId::new_random(),
        space_id: space,
        device_id: phone.device_id(),
        device_seq: DeviceSeq(1),
        base_seq: Seq(0),
        hlc: Hlc::new(1_600_000_000_000, 0),
        schema: 1,
        mutation: None,
        ops: vec![Op::Create { coll: CollectionId(1), rec, fields: vec![(FieldTag(1), Value::from("hello"))] }],
    };
    let change_id = change.change_id;
    let body = seal(change, &phone, &schema()).unwrap().to_bytes().unwrap();
    let held = Quarantined { space, seq: Seq(1), change_id, reason: "no epoch key".into(), body };
    ts.apply_remote_quarantining(space, &[], &[held]).unwrap();
    // An earlier version stored the box key, and the app ended there.
    ts.set_keyring_secret("boxes", &ps.keyring_secret("boxes").unwrap().unwrap()).unwrap();
    drop((ts, tablet));

    let client = Client::open(Config::new(schema()).path(dir.join("tablet")).account(account), Offline).unwrap();
    let note = || client.read(|s| s.get(space, "note", rec)).unwrap().map(|r| r.get("body"));
    for _ in 0..200 {
        if note().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(note(), Some(Value::from("hello")));
    assert_eq!(client.read(Store::quarantined).unwrap(), vec![]);
    drop(client);
    std::fs::remove_dir_all(&dir).unwrap();
}
