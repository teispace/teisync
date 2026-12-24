//! The kill switch per mutation (design §6.4): the operator turns a mutation off, for every tenant or one, every
//! version or one. A device's call to it is then refused before any handler runs:
//!
//! - **for now** (`retryable`): `retry`, with a message starting `mutation_paused:`. The device keeps the call and
//!   pushes it again after a growing pause; the space's later changes wait behind it (changes go in order).
//! - **for good**: `unsupported`, with a message starting `mutation_disabled:`. The call goes to the device's
//!   "Couldn't sync" list, where the app shows the operator's message.
//!
//! Switches come from the configuration and from storage (the admin API); each node reloads them every few seconds.
//! The most specific switch wins: this tenant before every tenant, this version before every version. Private spaces'
//! calls are sealed, so the server can't see them and no switch applies there.

use std::sync::{Arc, PoisonError, RwLock};

use teisync_foundation::{ErrorKind, TenantId};
use teisync_merge::MutationCall;
use teisync_storage::MutationSwitch;

/// The prefix of a refusal for now.
pub const PAUSED: &str = "mutation_paused";
/// The prefix of a refusal for good.
pub const DISABLED: &str = "mutation_disabled";

/// The switches this node applies: the configuration's, and the stored ones (the admin API's).
#[derive(Debug, Default)]
pub struct Switches {
    config: RwLock<Arc<[MutationSwitch]>>,
    stored: RwLock<Arc<[MutationSwitch]>>,
}

impl Switches {
    /// No mutation off.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the stored switches (as last read from storage).
    pub fn set(&self, switches: Vec<MutationSwitch>) {
        *self.stored.write().unwrap_or_else(PoisonError::into_inner) = switches.into();
    }

    /// Replaces the configuration's switches.
    pub fn set_config(&self, switches: Vec<MutationSwitch>) {
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = switches.into();
    }

    /// The configuration's switches.
    pub fn configured(&self) -> Arc<[MutationSwitch]> {
        self.config.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Every switch applied now: the configuration's, then the stored ones.
    pub fn all(&self) -> Vec<MutationSwitch> {
        let stored = self.stored.read().unwrap_or_else(PoisonError::into_inner).clone();
        self.configured().iter().chain(stored.iter()).cloned().collect()
    }

    /// The switch that turns `call` off in `tenant`, the most specific one.
    pub fn find(&self, tenant: TenantId, call: &MutationCall) -> Option<MutationSwitch> {
        let (config, stored) = (self.configured(), self.stored.read().unwrap_or_else(PoisonError::into_inner).clone());
        // The configuration's first: of two alike, it wins.
        config
            .iter()
            .chain(stored.iter())
            .filter(|s| s.name == call.name)
            .filter(|s| s.tenant.is_none_or(|t| t == tenant) && s.version.is_none_or(|v| v == call.version))
            .fold(None::<&MutationSwitch>, |best, s| match best {
                Some(b) if (b.tenant.is_some(), b.version.is_some()) >= (s.tenant.is_some(), s.version.is_some()) => {
                    Some(b)
                }
                _ => Some(s),
            })
            .cloned()
    }

    /// The refusal for `call` in `tenant`, if a switch turns it off: its kind, message and whether it is for now.
    pub fn refusal(&self, tenant: TenantId, call: &MutationCall) -> Option<(ErrorKind, String, bool)> {
        let s = self.find(tenant, call)?;
        let (kind, prefix) = if s.retryable { (ErrorKind::Retry, PAUSED) } else { (ErrorKind::Unsupported, DISABLED) };
        Some((kind, format!("{prefix}: {}@{}: {}", call.name, call.version, s.message), s.retryable))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teisync_foundation::Value;

    fn sw(tenant: Option<TenantId>, version: Option<u32>, retryable: bool, message: &str) -> MutationSwitch {
        MutationSwitch {
            tenant,
            name: "order.place".into(),
            version,
            retryable,
            message: message.into(),
            updated_ms: 0,
        }
    }

    #[test]
    fn the_most_specific_switch_wins() {
        let (t, other) = (TenantId::new_random(), TenantId::new_random());
        let call = |version| MutationCall { name: "order.place".into(), version, args: Value::Null };
        let s = Switches::new();
        assert_eq!(s.refusal(t, &call(1)), None);
        s.set_config(vec![sw(None, None, true, "everyone")]);
        s.set(vec![sw(None, None, false, "stored alike"), sw(Some(t), Some(2), false, "mine v2")]);
        assert_eq!(
            s.refusal(t, &call(1)),
            Some((ErrorKind::Retry, "mutation_paused: order.place@1: everyone".into(), true))
        );
        assert_eq!(
            s.refusal(t, &call(2)),
            Some((ErrorKind::Unsupported, "mutation_disabled: order.place@2: mine v2".into(), false))
        );
        assert_eq!(s.find(other, &call(2)).unwrap().message, "everyone");
        let other_name = MutationCall { name: "order.cancel".into(), version: 1, args: Value::Null };
        assert_eq!(s.refusal(t, &other_name), None);
        s.set(Vec::new());
        s.set_config(Vec::new());
        assert_eq!(s.refusal(t, &call(2)), None);
    }
}
