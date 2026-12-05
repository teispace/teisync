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
        match self.expires_at {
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
}
