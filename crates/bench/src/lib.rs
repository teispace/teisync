//! Shared fixtures for the benchmarks in `benches/`: one schema, a wall clock and change sets shaped like an
//! app's (a note with a title, a body, a counter, tags and a map).
//!
//! Run them with `cargo bench -p teisync-bench`; `docs/benchmarks.md` has the numbers. [`budgets`] is the CI gate
//! on the design's budgets (the `budgets` binary).

pub mod budgets;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use teisync_foundation::{ChangeId, Clock, DeviceId, DeviceSeq, Hlc, RecordId, Seq, SpaceId, Value};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::Schema;

/// The schema every benchmark uses.
pub const SCHEMA: &str = r#"
version = 1
[collections.note]
id = 1
[collections.note.fields]
title = { tag = 1, type = "text" }
body  = { tag = 2, type = "text" }
stars = { tag = 3, type = "i64", merge = "counter" }
tags  = { tag = 4, type = "set<text>" }
meta  = { tag = 5, type = "map<i64>" }
odo   = { tag = 6, type = "f64", merge = "max" }
[collections.ride]
id = 2
fields = { name = { tag = 1, type = "text" } }
[collections.track]
id = 3
kind = "append"
parent = "ride"
"#;

/// The parsed [`SCHEMA`].
///
/// # Panics
///
/// Never: the schema is fixed.
#[must_use]
pub fn schema() -> Arc<Schema> {
    #[allow(clippy::expect_used)]
    Arc::new(Schema::from_toml(SCHEMA).expect("the bench schema parses"))
}

/// The system clock.
#[derive(Debug, Clone, Copy)]
pub struct Wall;

impl Clock for Wall {
    fn now_ms(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// A body of about `len` bytes of text that compresses like prose.
#[must_use]
pub fn prose(len: usize, salt: u64) -> String {
    const WORDS: [&str; 16] = [
        "walk", "the", "morning", "road", "was", "wet", "and", "cold", "we", "stopped", "for", "tea", "near", "river",
        "then", "climbed",
    ];
    let mut s = String::with_capacity(len + 8);
    let mut x = salt.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    while s.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push_str(WORDS[(x % 16) as usize]);
        s.push(' ');
    }
    s
}

/// A ride track as a phone records it, one point a second from second `t0`: time (ms), latitude and longitude
/// (degrees × 10⁷), altitude (cm) and speed (cm/s), with GPS-like noise. Five columns, `n` points.
///
/// # Panics
///
/// Never: the shape is fixed and time only goes up.
#[must_use]
pub fn track(t0: i64, n: i64) -> teisync_foundation::Points {
    let mut x = (t0 as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut noise = move |span: i64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % (2 * span as u64 + 1)) as i64 - span
    };
    let values = (t0..t0 + n)
        .flat_map(|t| {
            [
                t * 1000,
                277_000_000 + t * 95 + noise(3),
                853_000_000 - t * 61 + noise(3),
                140_000 + noise(40),
                1_400 + noise(80),
            ]
        })
        .collect();
    #[allow(clippy::expect_used)]
    teisync_foundation::Points::new(5, values).expect("a track is well formed")
}

/// Change sets from one device: change `i` creates note `i` with every field set.
#[derive(Debug)]
pub struct Changes {
    space: SpaceId,
    device: DeviceId,
    next: u64,
    body_len: usize,
}

impl Changes {
    /// A device writing to `space`, with bodies of about `body_len` bytes.
    #[must_use]
    pub fn new(space: SpaceId, body_len: usize) -> Self {
        Self::for_device(space, DeviceId::new_random(), body_len)
    }

    /// The same, from a given device (the server takes a session's changes only from its own device).
    #[must_use]
    pub fn for_device(space: SpaceId, device: DeviceId, body_len: usize) -> Self {
        Self { space, device, next: 0, body_len }
    }

    /// The next `n` change sets, stamped now.
    #[must_use]
    pub fn take(&mut self, n: usize) -> Vec<ChangeSet> {
        (0..n).map(|_| self.one()).collect()
    }

    fn one(&mut self) -> ChangeSet {
        self.next += 1;
        let i = self.next;
        let coll = teisync_foundation::CollectionId(1);
        let rec = RecordId::new_v7(Wall.now_ms());
        let tag = teisync_foundation::FieldTag;
        let ops = vec![
            Op::Create {
                coll,
                rec,
                fields: vec![
                    (tag(1), Value::Text(format!("Note {i}"))),
                    (tag(2), Value::Text(prose(self.body_len, i))),
                    (tag(6), Value::F64(i as f64)),
                ],
            },
            Op::Add { coll, rec, tag: tag(3), delta: 1 },
            Op::SetAdd { coll, rec, tag: tag(4), elem: Value::Text("work".into()) },
            Op::Put { coll, rec, tag: tag(5), key: "km".into(), value: Value::I64(i as i64) },
        ];
        ChangeSet {
            change_id: ChangeId::new_random(),
            space_id: self.space,
            device_id: self.device,
            device_seq: DeviceSeq(i),
            base_seq: Seq::ZERO,
            hlc: Hlc::new(Wall.now_ms(), 0),
            schema: 1,
            mutation: None,
            ops,
        }
    }
}
