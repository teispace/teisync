//! Device registration: certificates, the pinned identity, the token's device, revocation.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_client::Outgoing;
use teisync_crypto::keys::{AccountKeys, DeviceKeys};
use teisync_foundation::{AccountId, DeviceId, ErrorKind, SystemClock, TenantId};
use teisync_server_core::{CoreError, Server};
use teisync_storage::SyncStore;
use teisync_storage_sqlite::SqliteStore;

fn cert(account: &AccountKeys, device: DeviceId, keys: &DeviceKeys) -> Vec<u8> {
    postcard::to_stdvec(&account.certify(device, &keys.public(), 1)).unwrap()
}

fn refused(r: Result<(), CoreError>) -> ErrorKind {
    match r {
        Err(CoreError::Refused(kind, _)) => kind,
        other => panic!("refusal expected: {other:?}"),
    }
}

#[tokio::test]
async fn devices_register_once_per_identity_and_can_be_removed() {
    let path = std::env::temp_dir().join(format!("teisync-devices-{}.db", uuid::Uuid::new_v4()));
    let store = SqliteStore::open(&path).await.unwrap();
    store.migrate().await.unwrap();
    let server = Server::new(Arc::new(store), None, Arc::new(SystemClock));
    let (tenant, account) = (TenantId::new_random(), AccountId::new_random());
    let (me, thief) = (AccountKeys::generate().unwrap(), AccountKeys::generate().unwrap());
    let (d1, k1) = (DeviceId::new_random(), DeviceKeys::generate().unwrap());
    let hello = |device| Outgoing::Hello { device, schema: 0, cursors: vec![] };

    let (s, _) = server.hello(tenant, account, &hello(d1)).await.unwrap();
    assert_eq!(s.sign_key, None, "not registered yet");
    server.register_device(tenant, account, Some(d1), &cert(&me, d1, &k1)).await.unwrap();
    server.register_device(tenant, account, Some(d1), &cert(&me, d1, &k1)).await.unwrap();
    let (s, _) = server.hello(tenant, account, &hello(d1)).await.unwrap();
    assert_eq!(s.sign_key, Some(k1.public().sign));

    // Another identity can't add devices to this account; a token for one device can't register another; the
    // same device can't swap its key; garbage is refused.
    let (d2, k2) = (DeviceId::new_random(), DeviceKeys::generate().unwrap());
    assert_eq!(
        refused(server.register_device(tenant, account, None, &cert(&thief, d2, &k2)).await),
        ErrorKind::Forbidden
    );
    assert_eq!(
        refused(server.register_device(tenant, account, Some(d1), &cert(&me, d2, &k2)).await),
        ErrorKind::Forbidden
    );
    assert_eq!(
        refused(server.register_device(tenant, account, Some(d1), &cert(&me, d1, &k2)).await),
        ErrorKind::Forbidden
    );
    assert_eq!(refused(server.register_device(tenant, account, None, b"not a cert").await), ErrorKind::Invalid);
    server.register_device(tenant, account, Some(d2), &cert(&me, d2, &k2)).await.unwrap();

    // A removed device's key stops working at its next handshake and it can't come back.
    assert!(server.revoke_device(tenant, account, d1).await.unwrap());
    let (s, _) = server.hello(tenant, account, &hello(d1)).await.unwrap();
    assert_eq!(s.sign_key, None);
    assert_eq!(
        refused(server.register_device(tenant, account, Some(d1), &cert(&me, d1, &k1)).await),
        ErrorKind::Forbidden
    );

    drop(server);
    for suffix in ["", "-wal", "-shm"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}
