//! Group commit (design §4.5): pushes to one space that wait for its write lock at the same time on this node share
//! one transaction.
//!
//! Each push joins its space's lane. Whoever holds the lane's leader lock takes everything queued (up to
//! [`Config::max_push_changes`](crate::Config::max_push_changes) changes), runs it as one pass over the space and
//! answers each push; a push answered meanwhile returns without leading. A space with one writer at a time sees no
//! difference: its lane holds one push. Many devices liking one post wait for one lock take and one commit per
//! group instead of one each, so the lock's hold time is shared.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use teisync_client::Envelope;
use teisync_foundation::{SpaceId, TenantId};
use teisync_storage::Member;
use tokio::sync::oneshot;

use crate::policy::Policies;
use crate::{CoreError, Pushed, Session, fields};

/// One device's push, waiting in its space's lane.
pub(crate) struct Waiting {
    /// Which push it is, so a leader finds its own.
    pub(crate) token: u64,
    pub(crate) session: Session,
    pub(crate) changes: Vec<Envelope>,
    /// The account's membership, read before queueing.
    pub(crate) member: Option<Member>,
    pub(crate) fetched: fields::Fetched,
    pub(crate) policies: Policies,
    pub(crate) answer: oneshot::Sender<Result<Pushed, CoreError>>,
}

impl Waiting {
    /// Splits the push from where its answer goes.
    pub(crate) fn take_answer(mut self) -> (oneshot::Sender<Result<Pushed, CoreError>>, Self) {
        let answer = std::mem::replace(&mut self.answer, oneshot::channel().0);
        (answer, self)
    }
}

/// One space's queue of pushes and the lock its leader holds.
#[derive(Default)]
pub(crate) struct Lane {
    queue: Mutex<Vec<Waiting>>,
    pub(crate) leader: tokio::sync::Mutex<()>,
}

impl Lane {
    /// Queues `w`.
    pub(crate) fn enqueue(&self, w: Waiting) {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner).push(w);
    }

    /// The pushes queued first, as many as fit in `max_changes` changes (at least one).
    pub(crate) fn take(&self, max_changes: usize) -> Vec<Waiting> {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let mut n = 0;
        let mut total = 0;
        for w in q.iter() {
            if n > 0 && total + w.changes.len() > max_changes {
                break;
            }
            total += w.changes.len();
            n += 1;
        }
        q.drain(..n).collect()
    }

    fn is_idle(&self) -> bool {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
    }
}

/// The lanes of the spaces being pushed to on this node.
#[derive(Default)]
pub(crate) struct Lanes {
    lanes: Mutex<HashMap<(TenantId, SpaceId), Arc<Lane>>>,
    tokens: std::sync::atomic::AtomicU64,
}

impl Lanes {
    /// The lane of `space`, made when there is none.
    pub(crate) fn lane(&self, tenant: TenantId, space: SpaceId) -> Arc<Lane> {
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        lanes.entry((tenant, space)).or_default().clone()
    }

    /// A fresh token for a push.
    pub(crate) fn token(&self) -> u64 {
        self.tokens.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// Lets go of `lane`: it is forgotten when nobody else holds it and nothing waits in it.
    pub(crate) fn release(&self, tenant: TenantId, space: SpaceId, lane: &Arc<Lane>) {
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        // The map's handle and this one.
        if Arc::strong_count(lane) == 2 && lane.is_idle() {
            lanes.remove(&(tenant, space));
        }
    }
}
