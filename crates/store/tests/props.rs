//! Property tests for the device store (design §4.4): local writes, partial pushes and pulls, lost acks,
//! redeliveries and permanent rejections in any interleaving, and every device ends with the server's state,
//! byte for byte (the visible state is applied in a different order than the base, so this checks that the ops
//! really commute).
//!
//! Case count: `TEISYNC_PROP_CASES` (default 32; run thousands locally).
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use proptest::prelude::*;
use teisync_foundation::{ChangeId, Clock, CollectionId, RecordId, Seq, SpaceId, Value};
use teisync_merge::ChangeSet;
use teisync_schema::Schema;
use teisync_store::{Store, StoreError, Writer};

const SCHEMA: &str = r#"
version = 1
[collections.task]
id = 1
[collections.task.fields]
name  = { tag = 1, type = "text" }
high  = { tag = 2, type = "f64", merge = "max" }
low   = { tag = 3, type = "f64", merge = "min" }
views = { tag = 4, type = "i64", merge = "counter" }
tags  = { tag = 5, type = "set<text>" }
meta  = { tag = 6, type = "map<any>" }
code  = { tag = 7, type = "text", merge = "immutable" }
pick  = { tag = 8, type = "text", merge = "review" }
[collections.prefs]
id = 2
kind = "kv"
"#;

const DEVICES: usize = 3;

fn cases() -> u32 {
    std::env::var("TEISYNC_PROP_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(32)
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: cases(),
        failure_persistence: Some(Box::new(proptest::test_runner::FileFailurePersistence::WithSource("regressions"))),
        ..ProptestConfig::default()
    }
}

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn space() -> SpaceId {
    SpaceId::from_bytes([5; 16])
}

/// Three records every device can write to (derived ids, so several devices can create the same one).
fn rec(i: u8) -> RecordId {
    RecordId::derived(space(), CollectionId(1), &[i % 3])
}

fn word() -> impl Strategy<Value = &'static str> {
    prop_oneof![Just("a"), Just("b"), Just("c")]
}

fn mixed() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        (-2i64..3).prop_map(Value::I64),
        prop_oneof![Just(0.0), Just(-0.0), Just(1.0), Just(2.5)].prop_map(Value::F64),
        word().prop_map(Value::from),
    ]
}

#[derive(Clone, Debug)]
enum W {
    Create(u8, &'static str, Value),
    Name(u8, &'static str),
    High(u8, Value),
    Low(u8, Value),
    View(u8, i64),
    Tag(u8, &'static str),
    Untag(u8, &'static str),
    Put(u8, &'static str, Value),
    DelKey(u8, &'static str),
    Code(u8, &'static str),
    Pick(u8, &'static str),
    Resolve(u8, &'static str),
    Delete(u8),
    Restore(u8),
    KvPut(&'static str, Value),
    KvDel(&'static str),
}

fn w() -> impl Strategy<Value = W> {
    let r = 0u8..3;
    prop_oneof![
        (r.clone(), word(), mixed()).prop_map(|(r, n, o)| W::Create(r, n, o)),
        (r.clone(), word()).prop_map(|(r, n)| W::Name(r, n)),
        (r.clone(), mixed()).prop_map(|(r, v)| W::High(r, v)),
        (r.clone(), mixed()).prop_map(|(r, v)| W::Low(r, v)),
        (r.clone(), -3i64..4).prop_map(|(r, d)| W::View(r, d)),
        (r.clone(), word()).prop_map(|(r, t)| W::Tag(r, t)),
        (r.clone(), word()).prop_map(|(r, t)| W::Untag(r, t)),
        (r.clone(), word(), mixed()).prop_map(|(r, k, v)| W::Put(r, k, v)),
        (r.clone(), word()).prop_map(|(r, k)| W::DelKey(r, k)),
        (r.clone(), word()).prop_map(|(r, c)| W::Code(r, c)),
        (r.clone(), word()).prop_map(|(r, p)| W::Pick(r, p)),
        (r.clone(), word()).prop_map(|(r, p)| W::Resolve(r, p)),
        r.clone().prop_map(W::Delete),
        r.prop_map(W::Restore),
        (word(), mixed()).prop_map(|(k, v)| W::KvPut(k, v)),
        word().prop_map(W::KvDel),
    ]
}

fn write_one(w: &mut Writer<'_>, op: &W) -> Result<(), StoreError> {
    match op.clone() {
        W::Create(r, n, o) => w.create_with_id(
            "task",
            rec(r),
            [("name", n.into()), ("high", o), ("code", n.into()), ("views", 1i64.into())],
        ),
        W::Name(r, n) => w.set("task", rec(r), "name", n),
        W::High(r, v) => w.set("task", rec(r), "high", v),
        W::Low(r, v) => w.set("task", rec(r), "low", v),
        W::View(r, d) => w.add("task", rec(r), "views", d),
        W::Tag(r, t) => w.set_add("task", rec(r), "tags", t),
        W::Untag(r, t) => w.set_remove("task", rec(r), "tags", t),
        W::Put(r, k, v) => w.put("task", rec(r), "meta", k, v),
        W::DelKey(r, k) => w.del_key("task", rec(r), "meta", k),
        W::Code(r, c) => w.set("task", rec(r), "code", c),
        W::Pick(r, p) => w.set("task", rec(r), "pick", p),
        W::Resolve(r, p) => w.resolve("task", rec(r), "pick", p),
        W::Delete(r) => w.delete("task", rec(r)),
        W::Restore(r) => w.restore("task", rec(r)),
        W::KvPut(k, v) => w.kv_put("prefs", k.as_bytes(), v, None),
        W::KvDel(k) => w.kv_del("prefs", k.as_bytes()),
    }
}

/// One step of the interleaving.
#[derive(Clone, Debug)]
enum Step {
    /// A local transaction on a device (several ops, possibly on the same field).
    Write(usize, Vec<W>),
    /// The device pushes up to `n` pending changes; `lose_ack` drops the server's answer; `reject` makes the
    /// server refuse the first one for good.
    Push { dev: usize, n: usize, lose_ack: bool, reject: bool },
    /// The device pulls up to `n` changes of the log after its applied seq.
    Pull { dev: usize, n: usize },
    /// The server sends an old stretch of the log again.
    Redeliver { dev: usize, from: usize },
}

fn step() -> impl Strategy<Value = Step> {
    let dev = 0..DEVICES;
    prop_oneof![
        4 => (dev.clone(), prop::collection::vec(w(), 1..4)).prop_map(|(d, ops)| Step::Write(d, ops)),
        3 => (dev.clone(), 1usize..4, prop::bool::weighted(0.2), prop::bool::weighted(0.1))
            .prop_map(|(dev, n, lose_ack, reject)| Step::Push { dev, n, lose_ack, reject }),
        3 => (dev.clone(), 1usize..5).prop_map(|(dev, n)| Step::Pull { dev, n }),
        1 => (dev, 0usize..20).prop_map(|(dev, from)| Step::Redeliver { dev, from }),
    ]
}

/// A server that orders change sets, dedupes them by change id and can refuse them.
#[derive(Default)]
struct Server {
    log: Vec<(Seq, ChangeSet)>,
    seen: BTreeMap<ChangeId, Option<Seq>>,
}

impl Server {
    fn push(&mut self, s: &mut Store, n: usize, lose_ack: bool, reject: bool) {
        for (i, cs) in s.pending(space(), n).unwrap().into_iter().enumerate() {
            let answer = match self.seen.get(&cs.change_id) {
                Some(a) => *a,
                None if reject && i == 0 => {
                    self.seen.insert(cs.change_id, None);
                    None
                }
                None => {
                    let seq = Seq(self.log.len() as u64 + 1);
                    self.log.push((seq, cs.clone()));
                    self.seen.insert(cs.change_id, Some(seq));
                    Some(seq)
                }
            };
            if lose_ack {
                continue;
            }
            match answer {
                Some(seq) => s.ack(cs.change_id, seq).unwrap(),
                None => {
                    s.reject(cs.change_id, "forbidden", "refused").unwrap();
                }
            }
        }
    }

    fn pull(&self, s: &mut Store, n: usize) {
        let from = s.applied_seq(space()).unwrap().0 as usize;
        let tail: Vec<_> = self.log.iter().skip(from).take(n).cloned().collect();
        if !tail.is_empty() {
            s.apply_remote(space(), &tail).unwrap();
        }
    }
}

fn device(start: u64) -> Store {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(start)))).unwrap()
}

/// Everything a device shows, as stored: each record's full merge state and each kv entry.
fn state(s: &Store) -> Vec<Vec<Value>> {
    let mut rows = s
        .query(
            "SELECT id, _space, _deleted, name, high, low, views, tags, meta, code, pick, _meta FROM c_task ORDER BY id",
            &[],
        )
        .unwrap();
    rows.extend(s.query("SELECT space, coll, key, entry FROM _ts_kv ORDER BY space, coll, key", &[]).unwrap());
    rows
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn devices_converge_to_the_server_state(steps in prop::collection::vec(step(), 1..40)) {
        // Clocks start apart and tick at different rates per call, so stamps interleave.
        let mut devs: Vec<Store> = (0..DEVICES).map(|i| device(1_000 + i as u64 * 3)).collect();
        let mut server = Server::default();
        for st in &steps {
            match st {
                Step::Write(d, ops) => {
                    // A write may be refused locally (an op on a field kind it doesn't fit); that's fine.
                    let _ = devs[*d].write(space(), |w| ops.iter().try_for_each(|o| write_one(w, o)));
                }
                Step::Push { dev, n, lose_ack, reject } => server.push(&mut devs[*dev], *n, *lose_ack, *reject),
                Step::Pull { dev, n } => server.pull(&mut devs[*dev], *n),
                Step::Redeliver { dev, from } => {
                    let upto = devs[*dev].applied_seq(space()).unwrap().0 as usize;
                    let old: Vec<_> = server.log.iter().skip(*from).take(upto.saturating_sub(*from)).cloned().collect();
                    if !old.is_empty() {
                        devs[*dev].apply_remote(space(), &old).unwrap();
                    }
                }
            }
        }
        // Everyone back online: push everything (acks arrive), then pull everything.
        for d in &mut devs {
            server.push(d, usize::MAX, false, false);
        }
        for d in &mut devs {
            server.pull(d, usize::MAX);
            prop_assert!(d.pending(space(), 1).unwrap().is_empty());
        }
        // A fresh device that only reads the log is the server's state.
        let mut fresh = device(1);
        server.pull(&mut fresh, usize::MAX);
        let want = state(&fresh);
        for (i, d) in devs.iter().enumerate() {
            prop_assert_eq!(&state(d), &want, "device {} differs from the server state", i);
        }
    }
}
