//! Signed records (design §7.8): a create in a `signed` collection carries this device's signature over what it
//! wrote, in the signature field; apps never write that field, a device without keys can't create there, and the
//! signature travels with the record to other devices and other spaces.
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use teisync_foundation::{AccountId, Clock, CollectionId, FieldTag, RecordId, Seq, SpaceId, Value};
use teisync_schema::Schema;
use teisync_store::{RecordRef, RecordSigner, Store, StoreError};

const SCHEMA: &str = r#"
version = 1
[collections.service]
id = 1
signed = true
fields = { work = { tag = 1, type = "text" }, parts = { tag = 2, type = "set<text>", merge = "set" }, price = { tag = 3, type = "i64", visibility = "roles:[1]" }, memo = { tag = 4, type = "text", local = true }, km = { tag = 5, type = "i64" }, sig = { tag = 9, type = "bytes", signature = true } }
"#;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

/// One call to a signer: collection, record, time and values.
type Call = (CollectionId, RecordId, u64, Vec<(FieldTag, Value)>);

/// Signs by listing what it was given; keeps every call.
#[derive(Default)]
struct Lister(Mutex<Vec<Call>>);
impl RecordSigner for Lister {
    fn sign(
        &self,
        coll: CollectionId,
        rec: RecordId,
        ms: u64,
        values: &[(FieldTag, Value)],
    ) -> Result<Vec<u8>, String> {
        self.0.lock().unwrap().push((coll, rec, ms, values.to_vec()));
        Ok(format!("signed {rec} at {ms}: {values:?}").into_bytes())
    }
}

fn device_at(ms: u64) -> Store {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(ms)))).unwrap()
}

#[test]
fn a_create_is_signed_over_what_it_wrote_and_the_signature_goes_along() {
    let space = SpaceId::new_v7(1);
    let mut a = device_at(1_000);
    let fields = || {
        [
            ("work", Value::from("new chain")),
            ("parts", Value::List(vec!["chain".into(), "cassette".into(), "chain".into()])),
            ("price", Value::from(80)),
            ("memo", Value::from("for me")),
        ]
    };

    // No keys, no signed record.
    let err = a.write(space, |w| w.create("service", fields())).unwrap_err();
    assert!(matches!(err, StoreError::Invalid(ref m) if m.contains("signed")), "{err}");

    let signer = Arc::new(Lister::default());
    a.set_record_signer(Some(signer.clone()));
    let (id, _) = a.write(space, |w| w.create("service", fields())).unwrap();
    let calls = signer.0.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    let (coll, rec, ms, values) = &calls[0];
    assert_eq!((*coll, *rec), (CollectionId(1), id));
    let row = a.get(space, "service", id).unwrap().unwrap();
    assert_eq!(*ms, row.created.unwrap().hlc.ms(), "signed at the create's time");
    // The fields the create wrote that a signature covers, as the record shows them: a set's elements once, in its
    // canonical order; not the field with its own visibility, nor the local one, nor `km`, which the create didn't write.
    assert_eq!(
        values,
        &vec![
            (FieldTag(1), Value::from("new chain")),
            (FieldTag(2), Value::List(vec!["chain".into(), "cassette".into()])),
        ]
    );
    let bundle = row.get("sig");
    assert_eq!(bundle, Value::Bytes(format!("signed {id} at {ms}: {values:?}").into_bytes()));
    let state = a.record_state(space, "service", id).unwrap().unwrap();
    assert_eq!(state.get(FieldTag(9)), Some(bundle.clone()));

    // Apps never write the signature, in a create or after.
    let forged = || [("work", Value::from("x")), ("sig", Value::Bytes(vec![1]))];
    assert!(matches!(a.write(space, |w| w.create("service", forged())), Err(StoreError::Invalid(_))));
    let err = a.write(space, |w| w.set("service", id, "sig", Value::Bytes(vec![1]))).unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err}");
    // Edits don't sign again.
    a.write(space, |w| w.set("service", id, "work", "new chain and tyre")).unwrap();
    assert_eq!(signer.0.lock().unwrap().len(), 1);

    // Another device, without keys, takes the record with its signature.
    let mut b = device_at(5_000);
    let pending = a.pending(space, 10).unwrap();
    let changes: Vec<_> = pending.into_iter().enumerate().map(|(i, cs)| (Seq(i as u64 + 1), cs)).collect();
    b.apply_remote(space, &changes).unwrap();
    assert_eq!(b.get(space, "service", id).unwrap().unwrap().get("sig"), bundle);

    // A move to another space carries it as it is: the moving device signs nothing.
    let me = AccountId::new_random();
    a.set_grants(me, &[]).unwrap();
    let garage = SpaceId::new_v7(2);
    let moved = a.move_records(space, garage, &[RecordRef { collection: "service".into(), id }]).unwrap();
    assert_eq!(moved, 1);
    assert_eq!(a.get(garage, "service", id).unwrap().unwrap().get("sig"), bundle);

    // So does an export imported into a local space.
    let mut lines = Vec::new();
    a.export_lines(garage, &mut lines, &mut |_| serde_json::Value::Null).unwrap();
    let local = a.create_local_space("copy").unwrap();
    a.import_lines(local, &mut lines.as_slice(), &mut |_| None).unwrap();
    assert_eq!(a.get(local, "service", id).unwrap().unwrap().get("sig"), bundle);
    assert_eq!(signer.0.lock().unwrap().len(), 1);
}
