//! When a space's epoch keys should move to an MLS group, and when an MLS space owes a post-quantum rotation
//! (#186, `docs/research/mls-phase2.md` §3.5 and §3.7).
//!
//! - **The switch.** With the switch on ([`GroupKeysPolicy::auto_mls`], off by default until the owner signs off the
//!   MLS wire additions of #186), a space switches to MLS on its own once it has more than
//!   [`GroupKeysPolicy::mls_threshold`] members (200 by default). An admin's
//!   device makes it, as a `SetGroupKeys` with its rotation and the group's first commit. Spaces under a parent stay
//!   in phase 1; a space doesn't switch back on its own.
//! - **The post-quantum rotation.** Without a post-quantum MLS ciphersuite, MLS removes members with a classic one
//!   (`0x0003`). An admin's device then starts a phase-1 epoch (its key HPKE-wrapped, hybrid, to every member) every
//!   [`GroupKeysPolicy::pq_rotation`] (7 days by default). MLS epoch keys are mixed with the newest phase-1 key
//!   ([`teisync_crypto::mls::epoch_key`]), so that caps how long anything rests on the classic suite alone.
//!
//! Both are off until an MLS implementation is compiled in ([`MLS_SUITE`]): until then nothing here changes what a
//! device does.

use std::time::Duration;

use teisync_crypto::keys::SignPublic;
use teisync_crypto::membership::{GroupKeys, Log, ROLE_ADMIN};

/// The MLS ciphersuite of the MLS implementation compiled in, if any. `None`: no implementation, so no space
/// switches to MLS and no MLS rotation is due (the `mls` feature sets it: mls-rs with 0x0003).
#[cfg(not(feature = "mls"))]
pub const MLS_SUITE: Option<u16> = None;

/// The MLS ciphersuite of the MLS implementation compiled in: mls-rs on aws-lc-rs, 0x0003.
#[cfg(feature = "mls")]
pub const MLS_SUITE: Option<u16> = Some(teisync_crypto::mls_rs::SUITE);

/// The member count above which a space switches to MLS by default.
pub const DEFAULT_MLS_THRESHOLD: usize = 200;

/// How often an MLS space gets a post-quantum (phase-1) rotation by default.
pub const DEFAULT_PQ_ROTATION: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// What an admin's device does about how a space's keys travel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct GroupKeysPolicy {
    /// Switch a space to MLS on its own above [`Self::mls_threshold`] members. Off by default for now (no space moves
    /// to MLS until an app turns it on); an app that leaves it off keeps every space in phase 1.
    pub auto_mls: bool,
    /// The member count above which a space switches to MLS.
    pub mls_threshold: usize,
    /// How often an MLS space gets a phase-1 rotation (hybrid post-quantum wraps to every member).
    pub pq_rotation: Duration,
}

impl Default for GroupKeysPolicy {
    fn default() -> Self {
        Self { auto_mls: false, mls_threshold: DEFAULT_MLS_THRESHOLD, pq_rotation: DEFAULT_PQ_ROTATION }
    }
}

impl GroupKeysPolicy {
    /// The policy with the automatic switch on or off.
    #[must_use]
    pub fn with_auto_mls(mut self, on: bool) -> Self {
        self.auto_mls = on;
        self
    }

    /// The policy with another member threshold for the switch.
    #[must_use]
    pub fn with_mls_threshold(mut self, members: usize) -> Self {
        self.mls_threshold = members;
        self
    }

    /// The policy with another interval between post-quantum rotations of MLS spaces.
    #[must_use]
    pub fn with_pq_rotation(mut self, every: Duration) -> Self {
        self.pq_rotation = every;
        self
    }

    /// The group keys `me` (an admin's device) should switch the space with this log to, if any: MLS with `suite`
    /// (the implementation's, `None` when none is compiled in) once the space has more members than the threshold.
    pub fn switch_due(&self, log: &Log, me: &SignPublic, suite: Option<u16>) -> Option<GroupKeys> {
        let suite = suite?;
        let admin = log.member(me).is_some_and(|m| m.role == ROLE_ADMIN);
        let eligible = self.auto_mls
            && admin
            && !log.deleted()
            && log.parent().is_none()
            && log.switching().is_none()
            && log.group_keys() == GroupKeys::Hpke;
        (eligible && log.members().count() > self.mls_threshold).then_some(GroupKeys::Mls { suite })
    }

    /// Whether `me` (an admin's device) should start a phase-1 rotation of an MLS space: an MLS implementation is
    /// compiled in (`suite`), and the space's newest phase-1 epoch started at `last_ms` (Unix ms; `None`: unknown
    /// here, so due) at least [`Self::pq_rotation`] before `now_ms`.
    pub fn pq_rotation_due(
        &self,
        log: &Log,
        me: &SignPublic,
        suite: Option<u16>,
        last_ms: Option<u64>,
        now_ms: u64,
    ) -> bool {
        let admin = log.member(me).is_some_and(|m| m.role == ROLE_ADMIN);
        let every = u64::try_from(self.pq_rotation.as_millis()).unwrap_or(u64::MAX);
        suite.is_some()
            && admin
            && !log.deleted()
            && log.switching().is_none()
            && log.group_keys().is_mls()
            && last_ms.is_none_or(|last| now_ms.saturating_sub(last) >= every)
    }
}

#[cfg(test)]
mod tests {
    use teisync_crypto::keys::AccountKeys;
    use teisync_crypto::membership::Action;
    use teisync_foundation::SpaceId;

    use super::*;

    const SUITE: Option<u16> = Some(0x0003);
    const DAY: u64 = 24 * 60 * 60 * 1000;

    fn step(log: &mut Log, who: &AccountKeys, a: Action) {
        let e = log.sign(who, a).unwrap();
        log.apply(e).unwrap();
    }

    /// A space with its admin and `n` more members.
    fn space(n: usize) -> (Log, AccountKeys, AccountKeys) {
        let alice = AccountKeys::generate().unwrap();
        let mut log = Log::genesis(SpaceId::new_v7(3), &alice).unwrap();
        let mut last = None;
        for _ in 0..n {
            let k = AccountKeys::generate().unwrap();
            step(&mut log, &alice, Action::Add { account: k.identity_public(), boxk: k.box_public(), role: 2 });
            last = Some(k);
        }
        (log, alice, last.unwrap())
    }

    #[test]
    fn a_space_switches_to_mls_above_the_threshold_unless_the_app_turned_it_off() {
        let (mut log, alice, bob) = space(3);
        let me = alice.identity_public();
        assert_eq!(
            GroupKeysPolicy::default().with_mls_threshold(3).switch_due(&log, &me, SUITE),
            None,
            "off by default"
        );
        let small = GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(4);
        assert_eq!(small.switch_due(&log, &me, SUITE), None, "4 members");
        let policy = GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(3);
        assert_eq!(policy.switch_due(&log, &me, SUITE), Some(GroupKeys::Mls { suite: 3 }));
        // Only an admin's device switches; the app can turn the switch off.
        assert_eq!(policy.switch_due(&log, &bob.identity_public(), SUITE), None);
        assert_eq!(policy.with_auto_mls(false).switch_due(&log, &me, SUITE), None);
        // Already switching, or switched: nothing more.
        step(&mut log, &alice, Action::SetGroupKeys { keys: GroupKeys::Mls { suite: 3 } });
        assert_eq!(policy.switch_due(&log, &me, SUITE), None);
        step(&mut log, &alice, Action::Rotate { epoch: 1 });
        assert_eq!(policy.switch_due(&log, &me, SUITE), None);
    }

    #[cfg(not(feature = "mls"))]
    #[test]
    fn without_an_mls_implementation_nothing_is_due() {
        assert_eq!(MLS_SUITE, None);
        let (mut log, alice, _) = space(3);
        let me = alice.identity_public();
        let eager = GroupKeysPolicy::default().with_auto_mls(true).with_mls_threshold(0);
        assert_eq!(eager.switch_due(&log, &me, MLS_SUITE), None);
        step(&mut log, &alice, Action::SetGroupKeys { keys: GroupKeys::Mls { suite: 3 } });
        step(&mut log, &alice, Action::Rotate { epoch: 1 });
        assert!(!eager.pq_rotation_due(&log, &me, MLS_SUITE, None, 10 * DAY));
    }

    #[test]
    fn mls_spaces_get_a_scheduled_post_quantum_rotation() {
        let (mut log, alice, bob) = space(1);
        let me = alice.identity_public();
        let policy = GroupKeysPolicy::default();
        assert_eq!(policy.pq_rotation, Duration::from_secs(7 * 24 * 3600));
        // A phase-1 space doesn't need one: every epoch is post-quantum already.
        assert!(!policy.pq_rotation_due(&log, &me, SUITE, Some(0), 30 * DAY));
        step(&mut log, &alice, Action::SetGroupKeys { keys: GroupKeys::Mls { suite: 3 } });
        step(&mut log, &alice, Action::Rotate { epoch: 1 });
        let start = 100 * DAY;
        assert!(!policy.pq_rotation_due(&log, &me, SUITE, Some(start), start + 6 * DAY));
        assert!(policy.pq_rotation_due(&log, &me, SUITE, Some(start), start + 7 * DAY));
        assert!(policy.pq_rotation_due(&log, &me, SUITE, None, start), "never seen here: due");
        assert!(!policy.pq_rotation_due(&log, &bob.identity_public(), SUITE, Some(start), start + 8 * DAY), "admins");
        let daily = policy.with_pq_rotation(Duration::from_secs(24 * 3600));
        assert!(daily.pq_rotation_due(&log, &me, SUITE, Some(start), start + DAY));
    }
}
