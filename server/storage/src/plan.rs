//! The backend-neutral part of a commit: limits, device sequence checks and seq assignment. Every backend runs it
//! inside its transaction, so the rules are the same everywhere.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::BuildHasher;

use teisync_foundation::{DeviceId, DeviceSeq, Seq, Stamp};

use crate::error::StoreError;
use crate::types::{BatchEntry, CommitBatch, KvKey, KvLatestRow, NewOutboxEvent, StoreCaps};

/// What a commit will write, worked out before writing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CommitPlan {
    /// Per entry: its seq, or `None` for a rejection.
    pub seqs: Vec<Option<Seq>>,
    /// The head after the commit.
    pub head: Seq,
    /// How many changes are appended.
    pub accepted: u64,
    /// Each device's last device seq after the commit, sorted by device.
    pub device_seqs: Vec<(DeviceId, DeviceSeq)>,
}

/// Checks `batch` against `caps` and the stored device sequences (`last`, missing = none yet) and assigns seqs
/// after `head`.
///
/// Rules: no change id twice in the batch; each device's sequence goes up by exactly one per entry, rejections
/// included, except that the first entry of a device in [`CommitBatch::restored`] may skip ahead (never back);
/// accepted entries get `head+1, head+2…` in batch order.
pub fn plan_commit<H: BuildHasher>(
    head: Seq,
    batch: &CommitBatch,
    last: &HashMap<DeviceId, DeviceSeq, H>,
    caps: &StoreCaps,
) -> Result<CommitPlan, StoreError> {
    if batch.entries.len() > caps.max_batch_changes {
        return Err(StoreError::TooLarge(format!(
            "{} changes in one commit; the limit is {}",
            batch.entries.len(),
            caps.max_batch_changes
        )));
    }
    if batch.body_bytes() > caps.max_batch_bytes {
        return Err(StoreError::TooLarge(format!(
            "{} bytes in one commit; the limit is {}",
            batch.body_bytes(),
            caps.max_batch_bytes
        )));
    }
    let too_big = batch
        .entries
        .iter()
        .filter_map(|e| match e {
            BatchEntry::Accept(c) => Some(c.body.len()),
            BatchEntry::Reject(_) => None,
        })
        .chain(batch.records.iter().map(|r| r.body.len()))
        .find(|len| *len > caps.max_value_bytes);
    if let Some(len) = too_big {
        return Err(StoreError::TooLarge(format!("a {len}-byte value; the limit is {}", caps.max_value_bytes)));
    }

    let mut ids = HashSet::with_capacity(batch.entries.len());
    let mut devices: HashMap<DeviceId, DeviceSeq> = HashMap::new();
    let mut seqs = Vec::with_capacity(batch.entries.len());
    let mut next = head;
    for e in &batch.entries {
        if !ids.insert(e.change_id()) {
            return Err(StoreError::Invalid(format!("change {} appears twice in one commit", e.change_id())));
        }
        let first = !devices.contains_key(&e.device_id());
        let prev = devices.get(&e.device_id()).or_else(|| last.get(&e.device_id())).copied().unwrap_or_default();
        let expected = prev.next();
        let skips = first && e.device_seq() > expected && batch.restored.contains(&e.device_id());
        if e.device_seq() != expected && !skips {
            return Err(StoreError::DeviceSeqGap { device: e.device_id(), expected, got: e.device_seq() });
        }
        devices.insert(e.device_id(), e.device_seq());
        seqs.push(match e {
            BatchEntry::Accept(_) => {
                next = next.next();
                Some(next)
            }
            BatchEntry::Reject(_) => None,
        });
    }
    if batch.outbox.iter().any(|ev| ev.entry.is_some_and(|i| !matches!(seqs.get(i as usize), Some(Some(_))))) {
        return Err(StoreError::Invalid("an outbox event names an entry that isn't accepted".into()));
    }
    let mut device_seqs: Vec<_> = devices.into_iter().collect();
    device_seqs.sort_unstable();
    Ok(CommitPlan { seqs, head: next, accepted: next.0 - head.0, device_seqs })
}

impl CommitPlan {
    /// The seq an outbox event of the planned batch carries: its entry's, else the head after the commit.
    pub fn event_seq(&self, event: &NewOutboxEvent) -> Seq {
        event.entry.and_then(|i| self.seqs.get(i as usize).copied().flatten()).unwrap_or(self.head)
    }
}

impl CommitBatch {
    /// The distinct devices in the batch, sorted (to read their stored device sequences).
    pub fn devices(&self) -> Vec<DeviceId> {
        let mut d: Vec<_> = self.entries.iter().map(BatchEntry::device_id).collect();
        d.sort_unstable();
        d.dedup();
        d
    }

    /// The distinct keys of kv collections keeping only their latest entries that accepted changes write, sorted
    /// (to read the changes the store keeps for them).
    pub fn kv_keys(&self) -> Vec<KvKey> {
        let keys: BTreeSet<KvKey> = self
            .entries
            .iter()
            .filter_map(|e| match e {
                BatchEntry::Accept(c) => c.kv.map(|kv| kv.key),
                BatchEntry::Reject(_) => None,
            })
            .collect();
        keys.into_iter().collect()
    }
}

/// What a commit does to the keys of kv collections that keep only their latest entries (design §5).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct KvPlan {
    /// The change each key the batch moved keeps now, to write over the stored one.
    pub rows: Vec<(KvKey, KvLatestRow)>,
    /// The changes that leave the log: a key's older change, a new one older than the change kept, and the losers
    /// an earlier commit had to keep at its head.
    pub dropped: Vec<Seq>,
    /// Their bytes, which leave the space's count.
    pub freed: u64,
    /// New changes that lost but are the commit's last, so the head stays in the log: `(seq, bytes)`. The store
    /// remembers them (`kv_stale`) and drops them once a later change follows, at the next commit that writes such
    /// keys or at [`SyncStore::kv_expire`](crate::SyncStore::kv_expire).
    pub stale: Vec<(Seq, u64)>,
}

/// What [`SyncStore::kv_expire`](crate::SyncStore::kv_expire) drops: the changes of `lapsed` keys and the `stale`
/// changes below the head, with their bytes.
pub fn expired_plan(lapsed: &[(KvKey, KvLatestRow)], stale: &[(Seq, u64)]) -> KvPlan {
    let changes = lapsed.iter().map(|(_, r)| (r.change, r.bytes)).chain(stale.iter().copied());
    let (dropped, freed) = changes.fold((Vec::new(), 0u64), |(mut d, f), (seq, bytes)| {
        d.push(seq);
        (d, f.saturating_add(bytes))
    });
    KvPlan { dropped, freed, ..KvPlan::default() }
}

/// Works out which change each key keeps after a commit: of the stored one (`current`, read for
/// [`CommitBatch::kv_keys`]) and the batch's accepted changes for it (at their `seqs` from [`plan_commit`]), the one
/// with the highest stamp, the order devices merge entries in. The rest are dropped, so a late write from a device
/// that was offline never replaces a newer value. The commit's last change stays even when it loses: a device
/// moves its place in the log by the changes it gets, so the head is never a gap (devices merge it away); it goes
/// to [`KvPlan::stale`]. `stale` holds the space's stale changes from earlier commits, all below this one's, which
/// go now when the batch writes such keys.
pub fn plan_kv(
    batch: &CommitBatch,
    seqs: &[Option<Seq>],
    mut current: BTreeMap<KvKey, KvLatestRow>,
    stale: &[(Seq, u64)],
) -> KvPlan {
    let head = seqs.iter().flatten().max().copied();
    let (mut moved, mut dropped, mut freed, mut at_head) = (BTreeSet::new(), Vec::new(), 0u64, Vec::new());
    if batch.kv_keys().is_empty() {
        return KvPlan::default();
    }
    for (seq, bytes) in stale {
        dropped.push(*seq);
        freed = freed.saturating_add(*bytes);
    }
    for (e, seq) in batch.entries.iter().zip(seqs) {
        let (BatchEntry::Accept(c), Some(seq)) = (e, seq) else { continue };
        let Some(kv) = c.kv else { continue };
        let new = KvLatestRow {
            change: *seq,
            stamp: Stamp::new(c.hlc, c.device_id),
            bytes: c.body.len() as u64,
            lapses_ms: kv.lapses_ms,
        };
        let gone = match current.get(&kv.key) {
            Some(k) if k.stamp >= new.stamp && head == Some(new.change) => {
                at_head.push((new.change, new.bytes));
                continue;
            }
            Some(kept) if kept.stamp >= new.stamp => new,
            kept => {
                let kept = kept.copied();
                current.insert(kv.key, new);
                moved.insert(kv.key);
                let Some(kept) = kept else { continue };
                kept
            }
        };
        dropped.push(gone.change);
        freed = freed.saturating_add(gone.bytes);
    }
    let rows = moved.into_iter().filter_map(|k| current.get(&k).map(|r| (k, *r))).collect();
    KvPlan { rows, dropped, freed, stale: at_head }
}

/// What [`SyncStore::kv_reindex`](crate::SyncStore::kv_reindex) indexes: of `found` (changes still in the log that
/// write one key of a latest kv collection, read from the log), for each key the one with the highest stamp, when it
/// beats the change `current` keeps for the key or none is kept. A change kept as a losing head (`stale`) never
/// becomes a key's. Nothing leaves the log here: a prune drops what stays unindexed.
pub fn reindex_plan(
    current: &BTreeMap<KvKey, KvLatestRow>,
    found: &[(KvKey, KvLatestRow)],
    stale: &[(Seq, u64)],
) -> KvPlan {
    let stale: BTreeSet<Seq> = stale.iter().map(|(s, _)| *s).collect();
    let mut best: BTreeMap<KvKey, KvLatestRow> = BTreeMap::new();
    for (k, row) in found.iter().filter(|(_, r)| !stale.contains(&r.change)) {
        let beats = |o: &KvLatestRow| row.stamp > o.stamp && row.change != o.change;
        if current.get(k).is_none_or(beats) && best.get(k).is_none_or(beats) {
            best.insert(*k, *row);
        }
    }
    KvPlan { rows: best.into_iter().collect(), ..KvPlan::default() }
}

#[cfg(test)]
mod tests {
    use teisync_foundation::{ChangeId, Hlc};

    use super::*;
    use crate::types::{NewChange, Rejection};

    #[test]
    fn a_reindex_keeps_the_newest_found_change_over_the_stored_one() {
        use teisync_foundation::CollectionId;
        let a = DeviceId::from_bytes([1; 16]);
        let key = |k: u8| KvKey { coll: CollectionId(5), key: [k; 16] };
        let row = |seq: u64, ms: u64| KvLatestRow {
            change: Seq(seq),
            stamp: Stamp::new(Hlc::new(ms, 0), a),
            bytes: 1,
            lapses_ms: None,
        };
        let current = BTreeMap::from([(key(1), row(9, 50))]);
        // k1: 2 is older than the stored 9, 3 newer; k2: 4 and 5, 5 newer; k3: only 6, kept as a losing head.
        let found = [
            (key(1), row(2, 10)),
            (key(1), row(3, 60)),
            (key(2), row(5, 30)),
            (key(2), row(4, 20)),
            (key(3), row(6, 70)),
            (key(1), row(9, 50)),
        ];
        let plan = reindex_plan(&current, &found, &[(Seq(6), 1)]);
        assert_eq!(plan.rows, vec![(key(1), row(3, 60)), (key(2), row(5, 30))]);
        assert!(plan.dropped.is_empty() && plan.stale.is_empty() && plan.freed == 0);
        assert!(reindex_plan(&current, &[(key(1), row(9, 50))], &[]).rows.is_empty(), "the stored one stays");
    }

    fn accept(device: DeviceId, n: u64) -> BatchEntry {
        BatchEntry::Accept(NewChange {
            change_id: ChangeId::new_random(),
            device_id: device,
            device_seq: DeviceSeq(n),
            hlc: Hlc::new(1, 0),
            body: vec![1, 2, 3],
            series: None,
            kv: None,
            months: Vec::new(),
        })
    }

    #[test]
    fn a_key_keeps_its_newest_change() {
        use crate::types::{KvLatest, NewChange};
        use teisync_foundation::{ChangeId, CollectionId, Hlc};
        let (a, b) = (DeviceId::from_bytes([1; 16]), DeviceId::from_bytes([2; 16]));
        let key = |k: u8| KvKey { coll: CollectionId(5), key: [k; 16] };
        let put = |device, n: u64, ms: u64, k: u8| {
            BatchEntry::Accept(NewChange {
                change_id: ChangeId::new_random(),
                device_id: device,
                device_seq: DeviceSeq(n),
                hlc: Hlc::new(ms, 0),
                body: vec![0; n as usize],
                series: None,
                kv: Some(KvLatest { key: key(k), lapses_ms: Some(ms + 100) }),
                months: Vec::new(),
            })
        };
        let stored = KvLatestRow { change: Seq(3), stamp: Stamp::new(Hlc::new(20, 0), a), bytes: 9, lapses_ms: None };
        // seq 11 replaces the stored change; 12, older, loses at once; 13 and 14 write another key, 14 wins; 15 ties
        // 14's time from a device that sorts higher, and wins.
        let batch = CommitBatch {
            entries: vec![put(a, 1, 30, 1), put(b, 2, 25, 1), put(a, 3, 40, 2), put(a, 4, 50, 2), put(b, 5, 50, 2)],
            ..CommitBatch::default()
        };
        assert_eq!(batch.kv_keys(), vec![key(1), key(2)]);
        let seqs: Vec<_> = (11..=15).map(|n| Some(Seq(n))).collect();
        let p = plan_kv(&batch, &seqs, BTreeMap::from([(key(1), stored)]), &[(Seq(2), 7)]);
        assert_eq!(p.dropped, vec![Seq(2), Seq(3), Seq(12), Seq(13), Seq(14)]);
        assert_eq!(p.freed, 7 + 9 + 2 + 3 + 4);
        assert_eq!(p.stale, vec![]);
        let kept: Vec<_> = p.rows.iter().map(|(k, r)| (*k, r.change, r.bytes, r.lapses_ms)).collect();
        assert_eq!(kept, vec![(key(1), Seq(11), 1, Some(130)), (key(2), Seq(15), 5, Some(150))]);

        // A change that loses at the head stays as stale, and the key keeps its change.
        let late = CommitBatch { entries: vec![put(b, 6, 10, 1)], ..CommitBatch::default() };
        let p = plan_kv(&late, &[Some(Seq(16))], BTreeMap::from([(key(1), stored)]), &[]);
        assert_eq!(p, KvPlan { stale: vec![(Seq(16), 6)], ..KvPlan::default() });
        // A batch without such keys leaves earlier stale changes alone.
        let plain = CommitBatch::default();
        assert_eq!(plan_kv(&plain, &[], BTreeMap::new(), &[(Seq(16), 6)]), KvPlan::default());
    }

    #[test]
    fn assigns_after_head_and_skips_rejections() {
        let a = DeviceId::new_random();
        let b = DeviceId::new_random();
        let batch = CommitBatch {
            entries: vec![
                accept(a, 1),
                BatchEntry::Reject(Rejection {
                    change_id: ChangeId::new_random(),
                    device_id: b,
                    device_seq: DeviceSeq(5),
                    code: "forbidden".into(),
                    message: None,
                }),
                accept(a, 2),
            ],
            ..CommitBatch::default()
        };
        let last = HashMap::from([(b, DeviceSeq(4))]);
        let p = plan_commit(Seq(10), &batch, &last, &StoreCaps::default()).unwrap();
        assert_eq!(p.seqs, vec![Some(Seq(11)), None, Some(Seq(12))]);
        assert_eq!(p.head, Seq(12));
        assert_eq!(p.accepted, 2);
        assert_eq!(p.device_seqs.len(), 2);
        assert_eq!(batch.devices().len(), 2);
        let ev = |entry| NewOutboxEvent { feed: crate::FeedId("f".into()), entry, at_ms: 0, payload: vec![] };
        assert_eq!((p.event_seq(&ev(Some(2))), p.event_seq(&ev(None))), (Seq(12), Seq(12)));
        assert_eq!(p.event_seq(&ev(Some(0))), Seq(11));
    }

    #[test]
    fn a_restored_device_skips_ahead_once_and_never_back() {
        let (a, b) = (DeviceId::new_random(), DeviceId::new_random());
        let caps = StoreCaps::default();
        let last = HashMap::from([(a, DeviceSeq(10)), (b, DeviceSeq(3))]);
        // After a restore the database expects 11, but the device holds nothing before 15: its first entry skips.
        let batch =
            CommitBatch { entries: vec![accept(a, 15), accept(a, 16)], restored: vec![a], ..CommitBatch::default() };
        let p = plan_commit(Seq(4), &batch, &last, &caps).unwrap();
        assert_eq!((p.seqs, p.device_seqs), (vec![Some(Seq(5)), Some(Seq(6))], vec![(a, DeviceSeq(16))]));
        // Only the first entry, only forward, only for the devices named.
        let inner =
            CommitBatch { entries: vec![accept(a, 11), accept(a, 13)], restored: vec![a], ..CommitBatch::default() };
        assert!(matches!(plan_commit(Seq(4), &inner, &last, &caps), Err(StoreError::DeviceSeqGap { .. })));
        let back = CommitBatch { entries: vec![accept(a, 9)], restored: vec![a], ..CommitBatch::default() };
        assert!(matches!(plan_commit(Seq(4), &back, &last, &caps), Err(StoreError::DeviceSeqGap { .. })));
        let other = CommitBatch { entries: vec![accept(b, 7)], restored: vec![a], ..CommitBatch::default() };
        assert!(matches!(plan_commit(Seq(4), &other, &last, &caps), Err(StoreError::DeviceSeqGap { .. })));
    }

    #[test]
    fn refuses_gaps_repeats_and_oversize() {
        let a = DeviceId::new_random();
        let caps = StoreCaps::default();
        let gap = CommitBatch { entries: vec![accept(a, 2)], ..CommitBatch::default() };
        assert!(matches!(plan_commit(Seq(0), &gap, &HashMap::new(), &caps), Err(StoreError::DeviceSeqGap { .. })));
        let repeat = CommitBatch { entries: vec![accept(a, 1)], ..CommitBatch::default() };
        let last = HashMap::from([(a, DeviceSeq(1))]);
        assert!(matches!(plan_commit(Seq(0), &repeat, &last, &caps), Err(StoreError::DeviceSeqGap { .. })));
        let e = accept(a, 1);
        let twice = CommitBatch { entries: vec![e.clone(), e], ..CommitBatch::default() };
        assert!(matches!(plan_commit(Seq(0), &twice, &HashMap::new(), &caps), Err(StoreError::Invalid(_))));
        let stray = CommitBatch {
            entries: vec![accept(a, 1)],
            outbox: vec![NewOutboxEvent { feed: crate::FeedId("f".into()), entry: Some(1), at_ms: 0, payload: vec![] }],
            ..CommitBatch::default()
        };
        assert!(matches!(plan_commit(Seq(0), &stray, &HashMap::new(), &caps), Err(StoreError::Invalid(_))));
        let small = StoreCaps { max_value_bytes: 2, ..StoreCaps::default() };
        assert!(matches!(plan_commit(Seq(0), &repeat, &HashMap::new(), &small), Err(StoreError::TooLarge(_))));
    }
}
