//! Rate limits held across the cluster, in Valkey (design §8.3): the [`SharedLimits`] backend of the limiter when
//! the bus is Valkey and `[limits] cluster` isn't `false`.
//!
//! One call per request this node lets through, bounded by `limits.cluster_timeout_ms`. When Valkey fails or is
//! slow, the request has been judged by this node's buckets alone, which then hold the limits per node; every such
//! request is counted in `teisync_rate_limit_fallback_total`. After a failure Valkey is left alone for
//! [`PAUSE`], so a dead Valkey costs one timeout per pause and not one per request, and the warning is logged once
//! per pause.

use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use teisync_bus::ValkeyBus;
use teisync_server_core::{SharedBucket, SharedFuture, SharedLimits, SharedVerdict};
use teisync_telemetry::metrics;
use tokio::time::Instant;
use tracing::warn;

/// How long Valkey is left alone after it failed.
const PAUSE: Duration = Duration::from_secs(5);

/// Where the cluster's buckets are: Valkey, or a fake in tests.
pub(crate) trait TakeRates: Send + Sync + 'static {
    /// See [`ValkeyBus::take_rates`].
    fn take_rates(
        &self,
        buckets: &[(&str, u32, u32)],
    ) -> impl Future<Output = Result<Option<(usize, Duration)>, String>> + Send;
}

impl TakeRates for ValkeyBus {
    async fn take_rates(&self, buckets: &[(&str, u32, u32)]) -> Result<Option<(usize, Duration)>, String> {
        Self::take_rates(self, buckets).await.map_err(|e| e.to_string())
    }
}

/// The cluster's buckets, with a timeout and a pause after failures.
pub(crate) struct ClusterLimits<T> {
    backend: T,
    timeout: Duration,
    /// Until when Valkey is left alone.
    paused_until: Mutex<Option<Instant>>,
}

impl<T: TakeRates> ClusterLimits<T> {
    pub(crate) const fn new(backend: T, timeout: Duration) -> Self {
        Self { backend, timeout, paused_until: Mutex::new(None) }
    }

    fn paused(&self) -> bool {
        let mut p = self.paused_until.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match *p {
            Some(until) if Instant::now() < until => true,
            Some(_) => {
                *p = None;
                false
            }
            None => false,
        }
    }

    /// Valkey failed: pause it (logged once per pause) and let this node's judgement stand.
    fn failed(&self, why: &str) -> SharedVerdict {
        let mut p = self.paused_until.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if p.is_none() {
            warn!(
                error = why,
                pause_secs = PAUSE.as_secs(),
                "cluster rate limits unavailable; holding them per node meanwhile"
            );
        }
        *p = Some(Instant::now() + PAUSE);
        metrics().rate_limit_fallback();
        SharedVerdict::Unavailable
    }

    async fn judge(&self, buckets: &[SharedBucket]) -> SharedVerdict {
        if self.paused() {
            metrics().rate_limit_fallback();
            return SharedVerdict::Unavailable;
        }
        let asked: Vec<(&str, u32, u32)> =
            buckets.iter().map(|b| (b.key.as_str(), b.rate.per_sec, b.rate.burst)).collect();
        match tokio::time::timeout(self.timeout, self.backend.take_rates(&asked)).await {
            Ok(Ok(None)) => SharedVerdict::Allowed,
            Ok(Ok(Some((bucket, wait)))) => SharedVerdict::Refused {
                bucket,
                retry_after_ms: u64::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(u64::MAX).max(1),
            },
            Ok(Err(e)) => self.failed(&e),
            Err(_) => self.failed("timed out"),
        }
    }
}

impl<T: TakeRates> SharedLimits for ClusterLimits<T> {
    fn take<'a>(&'a self, buckets: &'a [SharedBucket]) -> SharedFuture<'a> {
        Box::pin(self.judge(buckets))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::{AtomicU32, Ordering};

    use teisync_server_core::Rate;

    use super::*;

    /// Answers with `answer`, after `delay`; counts the calls.
    struct Fake {
        answer: Result<Option<(usize, Duration)>, String>,
        delay: Duration,
        calls: AtomicU32,
    }

    impl TakeRates for Fake {
        async fn take_rates(&self, _: &[(&str, u32, u32)]) -> Result<Option<(usize, Duration)>, String> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(self.delay).await;
            self.answer.clone()
        }
    }

    fn limits(answer: Result<Option<(usize, Duration)>, String>, delay: Duration) -> ClusterLimits<Fake> {
        ClusterLimits::new(Fake { answer, delay, calls: AtomicU32::new(0) }, Duration::from_millis(50))
    }

    fn bucket() -> Vec<SharedBucket> {
        vec![SharedBucket { key: "k".into(), rate: Rate::new(1, 1) }]
    }

    #[tokio::test(start_paused = true)]
    async fn answers_pass_through_and_failures_pause_valkey() {
        let b = bucket();
        assert_eq!(limits(Ok(None), Duration::ZERO).take(&b).await, SharedVerdict::Allowed);
        let wait = Duration::from_micros(1500);
        assert_eq!(
            limits(Ok(Some((0, wait))), Duration::ZERO).take(&b).await,
            SharedVerdict::Refused { bucket: 0, retry_after_ms: 2 }
        );
        for l in [limits(Err("down".into()), Duration::ZERO), limits(Ok(None), Duration::from_secs(1))] {
            assert_eq!(l.take(&b).await, SharedVerdict::Unavailable);
            // Paused: nothing is asked until the pause ends.
            assert_eq!(l.take(&b).await, SharedVerdict::Unavailable);
            assert_eq!(l.backend.calls.load(Ordering::Relaxed), 1);
            tokio::time::advance(PAUSE).await;
            l.take(&b).await;
            assert_eq!(l.backend.calls.load(Ordering::Relaxed), 2);
        }
    }
}
