//! Entries of `kv` collections (design §2, §4.2): last writer wins per key, with an optional expiry.

use teisync_foundation::{Stamp, Value};

/// One key's merged state. A deletion is kept (as `None`) so an older write can't bring the key back.
#[derive(Clone, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
pub struct KvEntry {
    /// The value, or `None` once deleted.
    pub value: Option<Value>,
    /// The stamp of the write that won.
    pub stamp: Stamp,
    /// Unix milliseconds after which readers treat the entry as absent.
    pub expires_at: Option<u64>,
}

impl KvEntry {
    /// Merges a put (`Some`) or delete (`None`) written at `stamp`. Returns whether it won.
    pub fn merge(this: &mut Option<Self>, value: Option<Value>, stamp: Stamp, expires_at: Option<u64>) -> bool {
        match this {
            Some(cur) if cur.stamp >= stamp => false,
            _ => {
                *this = Some(Self { value, stamp, expires_at });
                true
            }
        }
    }

    /// The value as of `now_ms`: absent when deleted or expired.
    pub fn read(&self, now_ms: u64) -> Option<&Value> {
        self.read_within(now_ms, None)
    }

    /// When the entry lapses, in Unix milliseconds: its own `expires_at`, or `ttl_ms` after its stamp's time when
    /// that comes first (a kv collection that keeps only its latest entries, design §5). `None` when never.
    pub fn lapses_at(&self, ttl_ms: Option<u64>) -> Option<u64> {
        let ttl = ttl_ms.map(|t| self.stamp.hlc.ms().saturating_add(t));
        match (self.expires_at, ttl) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The value as of `now_ms` in a collection whose entries live `ttl_ms` after their write: absent when deleted,
    /// expired or older than that.
    pub fn read_within(&self, now_ms: u64, ttl_ms: Option<u64>) -> Option<&Value> {
        match self.lapses_at(ttl_ms) {
            Some(t) if t <= now_ms => None,
            _ => self.value.as_ref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teisync_foundation::{DeviceId, Hlc};

    #[test]
    fn last_writer_wins_and_expiry() {
        let st = |ms| Stamp::new(Hlc::new(ms, 0), DeviceId::nil());
        let mut e = None;
        assert!(KvEntry::merge(&mut e, Some(1i64.into()), st(2), Some(100)));
        assert!(!KvEntry::merge(&mut e, None, st(1), None));
        let entry = e.clone().unwrap();
        assert_eq!(entry.read(50), Some(&Value::I64(1)));
        assert_eq!(entry.read(100), None);
        assert!(KvEntry::merge(&mut e, None, st(3), None));
        assert_eq!(e.unwrap().read(0), None);
    }

    #[test]
    fn a_collection_ttl_counts_from_the_write() {
        let st = |ms| Stamp::new(Hlc::new(ms, 0), DeviceId::nil());
        let put = |at, expires_at| KvEntry { value: Some(Value::I64(1)), stamp: st(at), expires_at };
        assert_eq!(put(1_000, None).lapses_at(None), None);
        assert_eq!(put(1_000, None).lapses_at(Some(500)), Some(1_500));
        assert_eq!(put(1_000, Some(1_200)).lapses_at(Some(500)), Some(1_200));
        assert_eq!(put(1_000, Some(9_000)).lapses_at(Some(500)), Some(1_500));
        assert_eq!(put(1_000, None).read_within(1_499, Some(500)), Some(&Value::I64(1)));
        assert_eq!(put(1_000, None).read_within(1_500, Some(500)), None);
        assert_eq!(put(1_000, None).read_within(u64::MAX, None), Some(&Value::I64(1)));
    }
}
