//! Private spaces' rules policies as a push reads them (design §7.3, #166 part 3).
//!
//! A push of sealed changes needs the space's newest policy (its minimum rules version) and the newest policy of each
//! epoch it seals under. They are key events, and the key log has no index by kind, so each node keeps what it read
//! per space together with the key log's head it read it at: the head is one indexed lookup, and any key event
//! (a new policy among them) moves it, so a node never uses a policy another node has replaced.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use teisync_crypto::delivery::KeyPayload;
use teisync_crypto::policy::Policy;
use teisync_foundation::{ErrorKind, Seq, SpaceId, TenantId};
use teisync_storage::{KeyEventKind, SyncStore};

use crate::{CoreError, Server};

/// The most spaces a node keeps policies of; past it, it starts over.
const MAX_CACHED: usize = 4096;

/// The policies a push answers to.
#[derive(Clone, Debug, Default)]
pub(crate) struct Policies {
    /// The newest policy's minimum rules version (0: none).
    pub min_rules: u32,
    /// Each epoch's newest policy, for the epochs the push seals under that have one.
    pub by_epoch: HashMap<u32, Policy>,
    /// The space's current key epoch, by its membership log (0: no log yet).
    pub epoch: u32,
    /// Whether a member left or was removed and no new epoch started yet: they hold the current epoch's key.
    pub rotation_due: bool,
}

impl Policies {
    /// Why a sealed change under `epoch` waits (`None`: it may go in). A change sealed under an epoch older than the
    /// log's, or under the current one while a rotation is due, is under a key someone removed holds: the device
    /// takes the new key and seals it again (design §7.3, #188).
    pub(crate) fn stale(&self, epoch: u32) -> Option<String> {
        if epoch < self.epoch {
            Some(format!(
                "sealed under key epoch {epoch}, but the space is at epoch {}: sync its keys and seal again",
                self.epoch
            ))
        } else if self.rotation_due && epoch == self.epoch {
            Some("a member left and the space's next key epoch hasn't started: seal under the new epoch's key".into())
        } else {
            None
        }
    }
}

/// One space's policies as a node read them at key head `head`.
#[derive(Debug, Default)]
struct Cached {
    head: Seq,
    /// Whether `newest` was read at `head`.
    read: bool,
    newest: Option<Policy>,
    by_epoch: HashMap<u32, Option<Policy>>,
    /// The membership log's epoch and whether a rotation is due, read at `head`.
    log: Option<(u32, bool)>,
}

/// What a node read of spaces' policies, by the key head it read them at.
#[derive(Debug, Default)]
pub(crate) struct PolicyCache(Mutex<HashMap<(TenantId, SpaceId), Cached>>);

impl PolicyCache {
    fn with<T>(&self, f: impl FnOnce(&mut HashMap<(TenantId, SpaceId), Cached>) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl<S: SyncStore> Server<S> {
    /// A space's newest rules policy that holds for `epoch` (or the newest of all), with its seq, as stored.
    pub(crate) async fn policy_event(
        &self,
        tenant: TenantId,
        space: SpaceId,
        epoch: Option<u32>,
    ) -> Result<Option<(Seq, Policy)>, CoreError> {
        let Some(ev) = self.store.key_event_last(tenant, space, KeyEventKind::Policy, epoch).await? else {
            return Ok(None);
        };
        match KeyPayload::from_bytes(&ev.payload) {
            Ok(KeyPayload::Policy(p)) => Ok(Some((ev.seq, p))),
            _ => Err(CoreError::Refused(ErrorKind::Corrupt, "a stored rules policy".into())),
        }
    }

    /// The policies a push to `space` sealed under `epochs` answers to.
    pub(crate) async fn policies(
        &self,
        tenant: TenantId,
        space: SpaceId,
        epochs: impl IntoIterator<Item = u32>,
    ) -> Result<Policies, CoreError> {
        let head = self.store.key_head(tenant, space).await?;
        let key = (tenant, space);
        let cached = self.policy_cache.with(|c| {
            if c.len() > MAX_CACHED {
                c.clear();
            }
            let e = c.entry(key).or_default();
            if e.head != head {
                *e = Cached { head, ..Cached::default() };
            }
            e.read.then(|| e.newest.clone())
        });
        let newest = if let Some(n) = cached {
            n
        } else {
            let n = self.policy_event(tenant, space, None).await?.map(|(_, p)| p);
            self.policy_cache.with(|c| {
                if let Some(e) = c.get_mut(&key).filter(|e| e.head == head) {
                    (e.read, e.newest) = (true, n.clone());
                }
            });
            n
        };
        let cached_log = self.policy_cache.with(|c| c.get(&key).filter(|e| e.head == head).and_then(|e| e.log));
        let (epoch, rotation_due) = if let Some(l) = cached_log {
            l
        } else {
            // Replayed once per key head: any key event moves the head, so a removal is never missed.
            let log = self.log_of(tenant, space).await?;
            let due = log.pending_rotation() || self.removal_due(tenant, space, &log).await?;
            let l = (log.epoch(), due);
            self.policy_cache.with(|c| {
                if let Some(e) = c.get_mut(&key).filter(|e| e.head == head) {
                    e.log = Some(l);
                }
            });
            l
        };
        let mut out = Policies { epoch, rotation_due, ..Policies::default() };
        let Some(newest) = newest else { return Ok(out) };
        out.min_rules = newest.min_rules();
        for epoch in epochs {
            let p = if newest.epoch() == epoch {
                Some(newest.clone())
            } else if let Some(p) =
                self.policy_cache.with(|c| c.get(&key).and_then(|e| e.by_epoch.get(&epoch).cloned()))
            {
                p
            } else {
                let p = self.policy_event(tenant, space, Some(epoch)).await?.map(|(_, p)| p);
                self.policy_cache.with(|c| {
                    if let Some(e) = c.get_mut(&key).filter(|e| e.head == head) {
                        e.by_epoch.insert(epoch, p.clone());
                    }
                });
                p
            };
            out.by_epoch.extend(p.map(|p| (epoch, p)));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::Policies;

    #[test]
    fn a_change_sealed_under_a_key_someone_removed_holds_waits() {
        let at = |epoch, rotation_due| Policies { epoch, rotation_due, ..Policies::default() };
        assert_eq!(at(0, false).stale(0), None, "a space's first epoch");
        assert_eq!(at(2, false).stale(2), None, "the current epoch");
        assert!(at(2, false).stale(1).is_some(), "an epoch before a removal's rotation");
        assert!(at(2, true).stale(2).is_some(), "the current epoch, while a leave waits for its rotation");
        assert_eq!(at(2, true).stale(3), None, "not the server's to judge: the log has no such epoch yet");
    }
}
