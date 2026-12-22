//! Running a transaction again when it lost a lock conflict (design §8.2).
//!
//! Two transactions that lock the same rows in different orders deadlock, and the database rolls one of them back
//! (MySQL 1213, Postgres `40P01`); a Postgres transaction can also lose a serialisation check (`40001`). Each says
//! "try again": the transaction did nothing, and running it again usually goes through once the other one has
//! committed. A backend runs each of its own transactions through [`retry_conflicts`], so a lost race costs a few
//! milliseconds instead of a `retry` answer to the client. A lock wait timeout (MySQL 1205) is not run again: it
//! has already waited long, behind a lock held that long.
//!
//! Only a whole transaction, opened and committed inside the closure, is run again: never part of one, and never one
//! a caller holds open (a [`SpaceWrite`](crate::SpaceWrite)). After the last attempt the error goes up as it came, a
//! [`ErrorKind::Retry`](teisync_foundation::ErrorKind::Retry), so clients still back off.

use std::hash::{BuildHasher, Hasher};
use std::sync::OnceLock;
use std::time::Duration;

use crate::StoreError;

/// How many times a transaction runs at most: once, and twice more after a lost lock conflict.
pub const ATTEMPTS: u32 = 3;

/// The wait before the first re-run, at most; it doubles for the next one. Each wait is drawn between half of it
/// and all of it, so two transactions that just collided don't start again in step.
const BACKOFF: Duration = Duration::from_millis(20);

/// Told about re-runs, for metrics. Labels are operation names (a fixed set), never ids or values.
pub trait RetryObserver: Send + Sync {
    /// Transaction `op` lost a lock conflict and runs again.
    fn retried(&self, op: &'static str);
    /// Transaction `op` lost a lock conflict on its last attempt; the caller gets a `retry` error.
    fn exhausted(&self, op: &'static str);
}

static OBSERVER: OnceLock<&'static dyn RetryObserver> = OnceLock::new();

/// Sets the process's [`RetryObserver`]. Only the first call takes effect; returns whether this one did.
pub fn set_retry_observer(observer: &'static dyn RetryObserver) -> bool {
    OBSERVER.set(observer).is_ok()
}

/// Runs `run`, one whole transaction named `op`, up to [`ATTEMPTS`] times while it fails with an error `conflict`
/// says is a lost lock conflict, with a short jittered wait between attempts. Any other result, and the last
/// attempt's, is returned as it is.
///
/// `run` must be safe to run again after such a failure: everything it writes is in the transaction it opens and
/// commits (or a single statement), and it has no effect outside the database.
pub async fn retry_conflicts<T, F, Fut>(
    op: &'static str,
    conflict: fn(&StoreError) -> bool,
    mut run: F,
) -> Result<T, StoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, StoreError>>,
{
    let mut attempt = 1;
    loop {
        match run().await {
            Err(e) if conflict(&e) => {
                if attempt >= ATTEMPTS {
                    tracing::debug!(op, attempts = attempt, "storage transaction lost a lock conflict; giving up");
                    if let Some(o) = OBSERVER.get() {
                        o.exhausted(op);
                    }
                    return Err(e);
                }
                tracing::debug!(op, attempt, "storage transaction lost a lock conflict; running it again");
                if let Some(o) = OBSERVER.get() {
                    o.retried(op);
                }
                tokio::time::sleep(backoff(attempt)).await;
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// The wait after failed attempt `attempt` (from 1): between half and all of `BACKOFF * 2^(attempt-1)`.
fn backoff(attempt: u32) -> Duration {
    let ceiling = BACKOFF.saturating_mul(1 << attempt.saturating_sub(1).min(8));
    let half = ceiling / 2;
    // A fresh `RandomState` is keyed differently each time, so hashing nothing gives a new number.
    let r = std::collections::hash_map::RandomState::new().build_hasher().finish();
    let spread = u64::try_from(half.as_micros()).unwrap_or(u64::MAX).max(1);
    half + Duration::from_micros(r % spread)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use teisync_foundation::ErrorKind;

    use super::*;

    fn lost(e: &StoreError) -> bool {
        e.to_string().contains("deadlock")
    }

    fn deadlock() -> StoreError {
        StoreError::backend(ErrorKind::Retry, "deadlock")
    }

    #[tokio::test(start_paused = true)]
    async fn runs_again_after_a_lost_conflict_and_stops_at_the_last_attempt() {
        let runs = AtomicU32::new(0);
        let r = retry_conflicts("test", lost, || async {
            if runs.fetch_add(1, Ordering::Relaxed) == 0 { Err(deadlock()) } else { Ok(7) }
        })
        .await;
        assert_eq!(r.unwrap(), 7);
        assert_eq!(runs.load(Ordering::Relaxed), 2);

        let runs = AtomicU32::new(0);
        let r: Result<(), _> = retry_conflicts("test", lost, || async {
            runs.fetch_add(1, Ordering::Relaxed);
            Err(deadlock())
        })
        .await;
        assert_eq!(r.unwrap_err().kind(), ErrorKind::Retry, "the last error goes up as a retry");
        assert_eq!(runs.load(Ordering::Relaxed), ATTEMPTS);
    }

    #[tokio::test(start_paused = true)]
    async fn other_errors_are_not_run_again() {
        let runs = AtomicU32::new(0);
        let r: Result<(), _> = retry_conflicts("test", lost, || async {
            runs.fetch_add(1, Ordering::Relaxed);
            Err(StoreError::backend(ErrorKind::Retry, "another node is migrating"))
        })
        .await;
        assert!(r.is_err());
        assert_eq!(runs.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn backoff_is_small_jittered_and_grows() {
        for _ in 0..100 {
            let first = backoff(1);
            assert!(first >= Duration::from_millis(10) && first <= Duration::from_millis(20), "{first:?}");
            let second = backoff(2);
            assert!(second >= Duration::from_millis(20) && second <= Duration::from_millis(40), "{second:?}");
        }
    }
}
