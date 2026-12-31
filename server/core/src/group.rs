//! Group commit (design §4.5): pushes to one space that wait for its write lock at the same time on this node share
//! one transaction.
//!
//! Each push joins its space's lane. Whoever holds the lane's leader lock takes everything queued (up to
//! [`Config::max_push_changes`](crate::Config::max_push_changes) changes), runs it as one pass over the space and
//! answers each push; a push answered meanwhile returns without leading. A space with one writer at a time sees no
//! difference: its lane holds one push. Many devices liking one post wait for one lock take and one commit per
//! group instead of one each, so the lock's hold time is shared.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use teisync_client::Envelope;
use teisync_foundation::{DeviceId, SpaceId, TenantId};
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
    /// How many of `changes`, from the first, go again after a server restore (design §6.5).
    pub(crate) again: usize,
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

    /// A group for the leader whose push is `own`: its own push when still queued and no earlier push of its device
    /// waits, then the others in arrival order while they fit in `max_changes` changes. A group holds one push per
    /// device, so a device's pushes keep their order and a change sent twice is judged against its first answer;
    /// the rest wait for the next group.
    pub(crate) fn take(&self, own: u64, max_changes: usize) -> Vec<Waiting> {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let mut order: Vec<usize> = Vec::new();
        if let Some(i) = q.iter().position(|w| w.token == own)
            && !q[..i].iter().any(|w| w.session.device == q[i].session.device)
        {
            order.push(i);
        }
        let mut total: usize = order.iter().map(|&i| q[i].changes.len()).sum();
        let mut devices: HashSet<DeviceId> = order.iter().map(|&i| q[i].session.device).collect();
        for (i, w) in q.iter().enumerate() {
            if order.contains(&i) {
                continue;
            }
            // Later pushes of a device already in the group wait for the next one.
            if !devices.insert(w.session.device) {
                continue;
            }
            if !order.is_empty() && total + w.changes.len() > max_changes {
                break;
            }
            total += w.changes.len();
            order.push(i);
        }
        let mut taken: Vec<Option<Waiting>> = Vec::with_capacity(q.len());
        let mut kept = Vec::with_capacity(q.len());
        for (i, w) in q.drain(..).enumerate() {
            if order.contains(&i) {
                taken.push(Some(w));
            } else {
                taken.push(None);
                kept.push(w);
            }
        }
        *q = kept;
        order.into_iter().filter_map(|i| taken.get_mut(i).and_then(Option::take)).collect()
    }

    /// Takes back the push `token` if it still waits (its request was dropped).
    fn withdraw(&self, token: u64) {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner).retain(|w| w.token != token);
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
    /// A push's place in the lane of `space` (made when there is none), and a fresh token for it.
    pub(crate) fn join(&self, tenant: TenantId, space: SpaceId) -> Joined<'_> {
        let lane = {
            let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
            lanes.entry((tenant, space)).or_default().clone()
        };
        let token = self.tokens.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Joined { lanes: self, key: (tenant, space), lane: Some(lane), token }
    }
}

/// A push's hold on its space's lane. Dropped (answered, or its request dropped), it takes back its push if that
/// still waits, and forgets the lane when nobody else holds it and nothing waits in it.
pub(crate) struct Joined<'a> {
    lanes: &'a Lanes,
    key: (TenantId, SpaceId),
    lane: Option<Arc<Lane>>,
    /// The push's token.
    pub(crate) token: u64,
}

impl Joined<'_> {
    /// The lane (until drop).
    pub(crate) fn lane(&self) -> Option<&Lane> {
        self.lane.as_deref()
    }
}

impl Drop for Joined<'_> {
    fn drop(&mut self) {
        let Some(lane) = self.lane.take() else { return };
        lane.withdraw(self.token);
        let mut lanes = self.lanes.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        // Dropped under the map's lock, so of two holders letting go at once, the last sees only the map's handle.
        drop(lane);
        if lanes.get(&self.key).is_some_and(|l| Arc::strong_count(l) == 1 && l.is_idle()) {
            lanes.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use teisync_client::Envelope;
    use teisync_foundation::{AccountId, ChangeId, DeviceId, DeviceSeq, Hlc, Seq, SpaceId, TenantId};
    use teisync_merge::ChangeSet;
    use tokio::sync::oneshot;

    use super::{Lane, Waiting};
    use crate::Session;

    fn push(token: u64, device: DeviceId, changes: usize) -> Waiting {
        let session = Session {
            tenant: TenantId::from_bytes([1; 16]),
            account: AccountId::from_bytes([2; 16]),
            device,
            spaces: Vec::new(),
            sign_key: None,
            removed: false,
            schema: 1,
            asleep: None,
        };
        let change = |i: usize| {
            Envelope::Plain(ChangeSet {
                change_id: ChangeId::new_random(),
                space_id: SpaceId::from_bytes([3; 16]),
                device_id: device,
                device_seq: DeviceSeq(i as u64 + 1),
                base_seq: Seq::ZERO,
                hlc: Hlc::new(1, 0),
                schema: 1,
                mutation: None,
                ops: Vec::new(),
            })
        };
        Waiting {
            token,
            session,
            changes: (0..changes).map(change).collect(),
            again: 0,
            member: None,
            fetched: crate::fields::Fetched::default(),
            policies: crate::policy::Policies::default(),
            answer: oneshot::channel().0,
        }
    }

    fn tokens(group: &[Waiting]) -> Vec<u64> {
        group.iter().map(|w| w.token).collect()
    }

    #[test]
    fn a_group_takes_the_leaders_push_first_and_one_push_per_device() {
        let (a, b, c) =
            (DeviceId::from_bytes([10; 16]), DeviceId::from_bytes([11; 16]), DeviceId::from_bytes([12; 16]));
        let lane = Lane::default();
        for (token, device) in [(1, a), (2, b), (3, a), (4, c)] {
            lane.enqueue(push(token, device, 1));
        }
        // The leader's own push (4) first; a's second push waits for the next group.
        assert_eq!(tokens(&lane.take(4, 100)), [4, 1, 2]);
        assert_eq!(tokens(&lane.take(3, 100)), [3]);
        assert!(lane.take(9, 100).is_empty());
    }

    #[test]
    fn a_leaders_push_never_jumps_its_own_devices_earlier_push() {
        let (a, b) = (DeviceId::from_bytes([10; 16]), DeviceId::from_bytes([11; 16]));
        let lane = Lane::default();
        for (token, device) in [(1, a), (2, b), (3, a)] {
            lane.enqueue(push(token, device, 1));
        }
        assert_eq!(tokens(&lane.take(3, 100)), [1, 2]);
        assert_eq!(tokens(&lane.take(3, 100)), [3]);
    }

    #[test]
    fn a_group_stays_within_the_change_limit_but_takes_at_least_one_push() {
        let lane = Lane::default();
        for token in 1..=4 {
            lane.enqueue(push(token, DeviceId::from_bytes([token as u8; 16]), 40));
        }
        assert_eq!(tokens(&lane.take(1, 100)), [1, 2]);
        assert_eq!(tokens(&lane.take(4, 10)), [4]);
        assert_eq!(tokens(&lane.take(3, 10)), [3]);
        lane.enqueue(push(5, DeviceId::from_bytes([5; 16]), 40));
        lane.withdraw(5);
        assert!(lane.is_idle());
    }
}
