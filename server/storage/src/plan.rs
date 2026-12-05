//! The backend-neutral part of a commit: limits, device sequence checks and seq assignment. Every backend runs it
//! inside its transaction, so the rules are the same everywhere.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;

use teisync_foundation::{DeviceId, DeviceSeq, Seq};

use crate::error::StoreError;
use crate::types::{BatchEntry, CommitBatch, NewOutboxEvent, StoreCaps};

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
/// included; accepted entries get `head+1, head+2…` in batch order.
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
        let prev = devices.get(&e.device_id()).or_else(|| last.get(&e.device_id())).copied().unwrap_or_default();
        let expected = prev.next();
        if e.device_seq() != expected {
            return Err(StoreError::DeviceSeqGap { device: e.device_id(), expected, got: e.device_seq() });
        }
        devices.insert(e.device_id(), expected);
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
}

#[cfg(test)]
mod tests {
    use teisync_foundation::{ChangeId, Hlc};

    use super::*;
    use crate::types::{NewChange, Rejection};

    fn accept(device: DeviceId, n: u64) -> BatchEntry {
        BatchEntry::Accept(NewChange {
            change_id: ChangeId::new_random(),
            device_id: device,
            device_seq: DeviceSeq(n),
            hlc: Hlc::new(1, 0),
            body: vec![1, 2, 3],
            series: None,
        })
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
