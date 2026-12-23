//! A store key on a SQLite without a codec: the open fails closed and nothing is written in the clear. The tests link
//! plain bundled SQLite; the keyed path itself was checked by hand against SQLCipher 4.20.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;

use teisync_foundation::{ErrorKind, SpaceId, SystemClock};
use teisync_schema::Schema;
use teisync_store::{Store, StoreError, StoreKey};

fn schema() -> Arc<Schema> {
    Arc::new(Schema::from_toml("version = 1").unwrap())
}

#[test]
fn a_key_without_a_codec_fails_closed() {
    let dir = std::env::temp_dir().join(format!("teisync-cipher-{}", SpaceId::new_v7(0)));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.db");
    let key = StoreKey::from_bytes([0x5a; 32]);

    let err = Store::open_keyed(&path, &key, schema(), Arc::new(SystemClock)).unwrap_err();
    assert!(matches!(err, StoreError::NoCipher), "{err}");
    assert_eq!(err.kind(), ErrorKind::Unsupported);
    // Neither the message nor the debug form carries the key.
    for shown in [err.to_string(), format!("{err:?}"), format!("{key:?}")] {
        assert!(!shown.to_lowercase().contains("5a5a"), "{shown}");
    }
    // Nothing was written: no page, no engine table.
    let len = std::fs::metadata(&path).map_or(0, |m| m.len());
    assert_eq!(len, 0);

    // The same file still opens without a key.
    let store = Store::open(&path, schema(), Arc::new(SystemClock)).unwrap();
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
}
