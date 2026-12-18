//! teisync server telemetry (design §8.1): Prometheus metrics and a storage wrapper that times every call.
//!
//! - [`metrics`] is the process's one set of metrics; the server serves [`Metrics::encode`] on its metrics
//!   listener. Labels are fixed words (operations, outcomes, error kinds, route templates), never ids or values.
//! - [`MeteredStore`] wraps any [`SyncStore`](teisync_storage::SyncStore) and records each call's latency and
//!   failures by kind.
//! - [`next_id`] numbers connections and requests for log correlation.

mod metrics;
mod store;

pub use metrics::{FeedBacklog, Metrics, NotifyBacklog, metrics, next_id};
pub use store::{MeteredStore, MeteredWrite};
