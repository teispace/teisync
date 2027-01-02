//! Hybrid logical clock. Design §3: a `u64` with 48-bit Unix milliseconds and a 16-bit counter; a stamp is
//! `(hlc, device_id)` and the device id breaks ties. Stamps decide field values; the server sequence never does.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ids::DeviceId;

/// How far ahead of the server's time a stamp may be (5 minutes). Further ahead is refused with `clock_ahead`.
pub const MAX_DRIFT_MS: u64 = 5 * 60 * 1000;

const COUNTER_BITS: u32 = 16;
const COUNTER_MASK: u64 = (1 << COUNTER_BITS) - 1;
const MAX_MS: u64 = (1 << 48) - 1;

/// A hybrid logical clock reading.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize)]
pub struct Hlc(u64);

impl Hlc {
    /// The reading from milliseconds and a counter. Milliseconds above 48 bits are clamped.
    pub const fn new(ms: u64, counter: u16) -> Self {
        let ms = if ms > MAX_MS { MAX_MS } else { ms };
        Self((ms << COUNTER_BITS) | counter as u64)
    }

    /// The reading from its `u64` form.
    pub const fn from_u64(v: u64) -> Self {
        Self(v)
    }

    /// The `u64` form, which sorts like the clock.
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Unix milliseconds.
    pub const fn ms(self) -> u64 {
        self.0 >> COUNTER_BITS
    }

    /// The logical counter within one millisecond.
    pub const fn counter(self) -> u16 {
        (self.0 & COUNTER_MASK) as u16
    }

    /// The next reading after this one at the same or a later time.
    #[must_use]
    pub const fn successor(self) -> Self {
        if self.counter() == u16::MAX { Self::new(self.ms() + 1, 0) } else { Self(self.0 + 1) }
    }
}

impl fmt::Debug for Hlc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hlc({}.{})", self.ms(), self.counter())
    }
}

/// A field's last-writer-wins stamp: the clock reading, then the writing device to break ties.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Stamp {
    /// When the write happened, by the writer's hybrid clock.
    pub hlc: Hlc,
    /// Who wrote it; breaks ties between equal clock readings.
    pub device: DeviceId,
}

impl Stamp {
    /// A stamp for `device` at `hlc`.
    pub const fn new(hlc: Hlc, device: DeviceId) -> Self {
        Self { hlc, device }
    }
}

/// Wall-clock time, injected so tests and the simulator control it.
pub trait Clock: Send + Sync {
    /// Unix time in milliseconds.
    fn now_ms(&self) -> u64;
}

/// The system's wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// A stamp from another device that is too far ahead of this clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HlcError {
    /// The remote reading is more than [`MAX_DRIFT_MS`] ahead of local time.
    #[error("clock ahead: remote {remote_ms} ms, local {local_ms} ms")]
    Ahead {
        /// The remote reading's milliseconds.
        remote_ms: u64,
        /// This clock's corrected milliseconds.
        local_ms: u64,
    },
}

/// One device's hybrid logical clock, with an offset learned from the server's time.
#[derive(Debug, Clone, Default)]
pub struct HlcClock {
    last: Hlc,
    offset_ms: i64,
}

impl HlcClock {
    /// A clock that has issued nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// A clock resumed from the last reading it issued (persisted by the store).
    pub fn resume(last: Hlc, offset_ms: i64) -> Self {
        Self { last, offset_ms }
    }

    /// The last reading issued or observed.
    pub fn last(&self) -> Hlc {
        self.last
    }

    /// The learned offset from the server's time, in milliseconds.
    pub fn offset_ms(&self) -> i64 {
        self.offset_ms
    }

    /// Learns the offset from the server's time (sent with every server response).
    pub fn set_server_time(&mut self, server_ms: u64, wall_ms: u64) {
        self.offset_ms = i64::try_from(server_ms).unwrap_or(i64::MAX) - i64::try_from(wall_ms).unwrap_or(i64::MAX);
    }

    fn corrected(&self, wall_ms: u64) -> u64 {
        wall_ms.saturating_add_signed(self.offset_ms)
    }

    /// A new reading for a local write: never lower than any reading issued or observed before.
    pub fn now(&mut self, wall_ms: u64) -> Hlc {
        let phys = self.corrected(wall_ms);
        self.last = if phys > self.last.ms() { Hlc::new(phys, 0) } else { self.last.successor() };
        self.last
    }

    /// Takes in a reading from another device or the server, so later local readings sort after it.
    /// Refuses one more than [`MAX_DRIFT_MS`] ahead of local time, so one bad clock can't win every edit.
    pub fn observe(&mut self, remote: Hlc, wall_ms: u64) -> Result<(), HlcError> {
        let local_ms = self.corrected(wall_ms);
        if remote.ms() > local_ms.saturating_add(MAX_DRIFT_MS) {
            return Err(HlcError::Ahead { remote_ms: remote.ms(), local_ms });
        }
        if remote > self.last {
            self.last = remote;
        }
        Ok(())
    }
}

/// Whether the server accepts a stamp: not more than [`MAX_DRIFT_MS`] ahead of `server_ms`.
pub fn within_drift(stamp: Hlc, server_ms: u64) -> bool {
    stamp.ms() <= server_ms.saturating_add(MAX_DRIFT_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_order() {
        let h = Hlc::new(1_700_000_000_123, 7);
        assert_eq!((h.ms(), h.counter()), (1_700_000_000_123, 7));
        assert!(Hlc::new(5, 0) < Hlc::new(5, 1) && Hlc::new(5, 9) < Hlc::new(6, 0));
        assert_eq!(Hlc::from_u64(h.as_u64()), h);
    }

    #[test]
    fn readings_only_increase() {
        let mut c = HlcClock::new();
        let a = c.now(1000);
        let b = c.now(1000); // same millisecond: counter
        let d = c.now(900); // wall clock went back: still increases
        assert!(a < b && b < d);
        assert_eq!(b, Hlc::new(1000, 1));
    }

    #[test]
    fn counter_overflow_moves_to_next_ms() {
        let mut c = HlcClock::resume(Hlc::new(10, u16::MAX), 0);
        assert_eq!(c.now(10), Hlc::new(11, 0));
    }

    #[test]
    fn observe_advances_and_refuses_far_future() {
        let mut c = HlcClock::new();
        c.observe(Hlc::new(2000, 3), 1000).unwrap();
        assert_eq!(c.now(1000), Hlc::new(2000, 4));
        let far = Hlc::new(1000 + MAX_DRIFT_MS + 1, 0);
        assert!(matches!(c.observe(far, 1000), Err(HlcError::Ahead { .. })));
    }

    #[test]
    fn server_offset_corrects_a_slow_device() {
        let mut c = HlcClock::new();
        c.set_server_time(10_000, 4_000);
        assert_eq!(c.now(4_000).ms(), 10_000);
        assert!(within_drift(Hlc::new(10_000 + MAX_DRIFT_MS, 0), 10_000));
        assert!(!within_drift(Hlc::new(10_001 + MAX_DRIFT_MS, 0), 10_000));
    }

    #[test]
    fn stamps_break_ties_by_device() {
        let h = Hlc::new(1, 0);
        let lo = Stamp::new(h, DeviceId::from_bytes([1; 16]));
        let hi = Stamp::new(h, DeviceId::from_bytes([2; 16]));
        assert!(lo < hi);
    }
}
