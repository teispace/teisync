//! Series on the device (design §8b): chunks of a parent's points written, read by key range, synced to another
//! device, refused, and deleted with their parent.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use teisync_foundation::{Clock, Points, RecordId, Seq, SpaceId};
use teisync_merge::{ChangeSet, Op};
use teisync_schema::Schema;
use teisync_store::{SeriesRange, Store, StoreError};

const SCHEMA: &str = r#"
version = 1
[collections.ride]
id = 1
[collections.ride.fields]
name = { tag = 1, type = "text" }
[collections.track]
id = 2
kind = "append"
parent = "ride"
[collections.obd]
id = 3
kind = "append"
parent = "ride"
on_delete = "keep"
[collections.log]
id = 4
kind = "append"
"#;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed)
    }
}

fn device() -> Store {
    let schema = Arc::new(Schema::from_toml(SCHEMA).unwrap());
    Store::open_in_memory(schema, Arc::new(TestClock(AtomicU64::new(1_700_000_000_000)))).unwrap()
}

/// `n` points from `t0` (seconds): time in ms, then two more columns.
fn points(t0: i64, n: i64) -> Points {
    Points::new(3, (t0..t0 + n).flat_map(|t| [t * 1000, 277_000_000 + t * 15, 853_000_000 - t * 9]).collect()).unwrap()
}

fn keys(s: &Store, space: SpaceId, parent: RecordId, range: SeriesRange) -> Vec<i64> {
    let r = s.read_series(space, "track", parent, range).unwrap();
    r.parts.iter().flat_map(|p| p.points.keys().collect::<Vec<_>>()).collect()
}

fn new_ride(s: &mut Store, space: SpaceId) -> RecordId {
    s.write(space, |w| w.create("ride", [("name", "Hills".into())])).unwrap().0
}

/// Moves every pending change of `from` into `to` as if a server had ordered them.
fn sync(from: &mut Store, to: &mut Store, space: SpaceId, log: &mut Vec<(Seq, ChangeSet)>) {
    for cs in from.pending(space, 1000).unwrap() {
        let seq = Seq(log.len() as u64 + 1);
        log.push((seq, cs.clone()));
        from.ack(cs.change_id, seq).unwrap();
    }
    let have = to.applied_seq(space).unwrap();
    let tail: Vec<_> = log.iter().filter(|(s, _)| *s > have).cloned().collect();
    to.apply_remote(space, &tail).unwrap();
}

#[test]
fn chunks_number_themselves_and_read_by_range() {
    let space = SpaceId::new_v7(1);
    let mut s = device();
    let ride = new_ride(&mut s, space);
    for chunk in 0..3 {
        let (seq, change) = s.write(space, |w| w.append_series("track", ride, &points(chunk * 60, 60))).unwrap();
        assert_eq!(seq, chunk as u64 + 1);
        assert!(change.is_some());
    }
    let all = keys(&s, space, ride, SeriesRange::default());
    assert_eq!(all.len(), 180);
    assert!(all.windows(2).all(|w| w[0] < w[1]));
    // A range across a chunk boundary: [50 s, 70 s).
    let r = SeriesRange { from: Some(50_000), to: Some(70_000), limit: 0 };
    assert_eq!(keys(&s, space, ride, r), (50..70).map(|t| t * 1000).collect::<Vec<_>>());
    let read = s.read_series(space, "track", ride, r).unwrap();
    assert_eq!(read.parts.iter().map(|p| p.seq).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(read.parts[0].points.rows().next().unwrap(), &[50_000, 277_000_750, 852_999_550]);
    // Limits: cut inside a chunk, at a chunk's end, and exactly at the range's end.
    let cut = s.read_series(space, "track", ride, SeriesRange { limit: 70, ..SeriesRange::default() }).unwrap();
    assert_eq!((cut.len(), cut.more), (70, true));
    let cut = s.read_series(space, "track", ride, SeriesRange { limit: 60, ..SeriesRange::default() }).unwrap();
    assert_eq!((cut.len(), cut.more), (60, true));
    let all = s.read_series(space, "track", ride, SeriesRange { limit: 180, ..SeriesRange::default() }).unwrap();
    assert_eq!((all.len(), all.more), (180, false));
    // Empty and inverted ranges; another parent; another space.
    assert_eq!(keys(&s, space, ride, SeriesRange { from: Some(500_000), ..SeriesRange::default() }), Vec::<i64>::new());
    assert_eq!(keys(&s, space, ride, SeriesRange { from: Some(9), to: Some(9), limit: 0 }), Vec::<i64>::new());
    assert_eq!(keys(&s, space, RecordId::from_bytes([7; 16]), SeriesRange::default()), Vec::<i64>::new());
    assert_eq!(keys(&s, SpaceId::new_v7(1), ride, SeriesRange::default()), Vec::<i64>::new());
}

#[test]
fn a_chunk_is_its_own_write() {
    let space = SpaceId::new_v7(1);
    let mut s = device();
    let ride = new_ride(&mut s, space);
    let mixed = s.write(space, |w| {
        w.append_series("track", ride, &points(0, 5))?;
        w.set("ride", ride, "name", "Coast")
    });
    assert!(matches!(mixed, Err(StoreError::Invalid(_))));
    let two_series = s.write(space, |w| {
        w.append_series("track", ride, &points(0, 5))?;
        w.append_series("obd", ride, &points(0, 5))
    });
    assert!(matches!(two_series, Err(StoreError::Invalid(_))));
    // Nothing of the refused writes stayed.
    assert_eq!(keys(&s, space, ride, SeriesRange::default()), Vec::<i64>::new());
    // Two chunks of one series in one write are fine.
    s.write(space, |w| {
        w.append_series("track", ride, &points(0, 5))?;
        w.append_series("track", ride, &points(5, 5))
    })
    .unwrap();
    assert_eq!(keys(&s, space, ride, SeriesRange::default()).len(), 10);
    // Wrong collections.
    assert!(s.write(space, |w| w.append_series("log", ride, &points(0, 1))).is_err());
    assert!(s.write(space, |w| w.append_series("ride", ride, &points(0, 1))).is_err());
    assert!(s.write(space, |w| w.append("track", vec![1.into()])).is_err());
    assert!(s.write(space, |w| w.append("log", vec![1.into()])).is_ok());
}

#[test]
fn series_sync_and_go_with_their_parent() {
    let space = SpaceId::new_v7(1);
    let (mut a, mut b) = (device(), device());
    let mut log = Vec::new();
    let ride = new_ride(&mut a, space);
    for chunk in 0..4 {
        a.write(space, |w| w.append_series("track", ride, &points(chunk * 30, 30))).unwrap();
    }
    a.write(space, |w| w.append_series("obd", ride, &points(0, 10))).unwrap();
    sync(&mut a, &mut b, space, &mut log);
    let r = SeriesRange { from: Some(45_000), to: Some(75_000), limit: 0 };
    assert_eq!(keys(&b, space, ride, r), keys(&a, space, ride, r));
    assert_eq!(keys(&b, space, ride, SeriesRange::default()).len(), 120);
    // Applying the same changes again changes nothing.
    b.apply_remote(space, &log).unwrap();
    assert_eq!(keys(&b, space, ride, SeriesRange::default()).len(), 120);

    // Deleting the ride on b deletes its track (cascade) in the same change, and keeps its OBD log (keep).
    let ((), change) = b.write(space, |w| w.delete("ride", ride)).unwrap();
    assert!(change.is_some());
    let pending = b.pending(space, 10).unwrap();
    let ops = &pending.last().unwrap().ops;
    assert!(ops.iter().any(|op| matches!(op, Op::DeleteSeries { parent, .. } if *parent == ride)));
    assert_eq!(keys(&b, space, ride, SeriesRange::default()), Vec::<i64>::new());
    assert_eq!(b.read_series(space, "obd", ride, SeriesRange::default()).unwrap().len(), 10);
    sync(&mut b, &mut a, space, &mut log);
    assert_eq!(keys(&a, space, ride, SeriesRange::default()), Vec::<i64>::new());
    assert_eq!(a.read_series(space, "obd", ride, SeriesRange::default()).unwrap().len(), 10);
    // Restoring the ride doesn't bring the track back.
    a.write(space, |w| w.restore("ride", ride)).unwrap();
    assert_eq!(keys(&a, space, ride, SeriesRange::default()), Vec::<i64>::new());
    // An explicit delete removes the kept series.
    a.write(space, |w| w.delete_series("obd", ride)).unwrap();
    assert!(a.read_series(space, "obd", ride, SeriesRange::default()).unwrap().is_empty());
}

#[test]
fn a_refused_chunk_goes() {
    let space = SpaceId::new_v7(1);
    let mut s = device();
    let ride = new_ride(&mut s, space);
    s.write(space, |w| w.append_series("track", ride, &points(0, 10))).unwrap();
    let (_, change) = s.write(space, |w| w.append_series("track", ride, &points(10, 10))).unwrap();
    let tags = s.reject(change.unwrap(), "not_found", "its series was deleted").unwrap();
    assert!(tags.touches(space, teisync_foundation::CollectionId(2)));
    assert_eq!(keys(&s, space, ride, SeriesRange::default()), (0..10).map(|t| t * 1000).collect::<Vec<_>>());
    // The next chunk takes the refused one's number again.
    let (seq, _) = s.write(space, |w| w.append_series("track", ride, &points(10, 10))).unwrap();
    assert_eq!(seq, 2);
}

#[test]
fn damaged_points_from_elsewhere_are_skipped() {
    let space = SpaceId::new_v7(1);
    let (mut a, mut b) = (device(), device());
    let ride = new_ride(&mut a, space);
    a.write(space, |w| w.append_series("track", ride, &points(0, 10))).unwrap();
    let mut log = Vec::new();
    for mut cs in a.pending(space, 10).unwrap() {
        for op in &mut cs.ops {
            if let Op::Append { series: Some(c), .. } = op {
                c.points.truncate(3);
            }
        }
        log.push((Seq(log.len() as u64 + 1), cs));
    }
    b.apply_remote(space, &log).unwrap();
    assert_eq!(keys(&b, space, ride, SeriesRange::default()), Vec::<i64>::new());
}

#[test]
fn a_chunk_ordered_before_a_delete_stays_out_once_deleted_here() {
    let space = SpaceId::new_v7(1);
    let (mut a, mut b) = (device(), device());
    let mut log = Vec::new();
    let ride = new_ride(&mut a, space);
    a.write(space, |w| w.append_series("track", ride, &points(0, 10))).unwrap();
    sync(&mut a, &mut b, space, &mut log);
    // a writes another chunk; b deletes the series before it sees it. The server orders a's chunk first.
    a.write(space, |w| w.append_series("track", ride, &points(10, 10))).unwrap();
    b.write(space, |w| w.delete_series("track", ride)).unwrap();
    sync(&mut a, &mut b, space, &mut log);
    assert_eq!(keys(&b, space, ride, SeriesRange::default()), Vec::<i64>::new());
    // A deleted series takes no more chunks here.
    assert!(matches!(b.write(space, |w| w.append_series("track", ride, &points(20, 1))), Err(StoreError::Invalid(_))));
    // If the server refuses the delete, chunks from elsewhere show again.
    let pending = b.pending(space, 10).unwrap();
    b.reject(pending[0].change_id, "forbidden", "not allowed").unwrap();
    a.write(space, |w| w.append_series("track", ride, &points(30, 5))).unwrap();
    sync(&mut a, &mut b, space, &mut log);
    assert_eq!(keys(&b, space, ride, SeriesRange::default()).len(), 5);
}
