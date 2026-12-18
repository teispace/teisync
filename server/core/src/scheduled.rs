//! Scheduled notifications (design §14.2 B6, dead-man alerts): a member arms a notification that the server sends
//! later, even when the phone that armed it is gone. It fires at a set time ([`When::At`], a check-in timer) or once
//! the account has been silent for a while ([`When::Silence`], "the phone went quiet during a ride"): the app
//! extends the timer while all is well (a heartbeat), and the alert goes out when the extends stop.
//!
//! The account names each timer; the name is what extends or cancels it, and arming the same name again replaces
//! it, so a phone whose arming answer was lost can still cancel. The notification is a [`NotifyRequest`]: sealed on
//! the device, stored and forwarded by the server, never read. It is checked like a notification when armed, and
//! again when it fires (the account must still be an active member; recipients who left are passed over), then
//! queued for the notify worker in the same transaction that removes the timer.
//!
//! A silence timer may name an ephemeral channel of its space ([`ScheduleRequest::extend_on`]): the account's
//! messages there count as extends, so a phone that already streams its location needn't send heartbeats too. The
//! message path notes them cheaply, without a write per message; a timer that comes due fires only if the account hasn't
//! been heard there within its silence, and is otherwise moved to its silence after the last message.
//!
//! [`Server::fire_scheduled`] fires one leased timer; the timer loop in the server binary leases them as they come
//! due.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use teisync_foundation::{AccountId, ErrorKind, SpaceId, TenantId};
use teisync_storage::{ScheduledNotify, SyncStore};

use crate::notify::{NotifyClass, NotifyRequest, Recipients};
use crate::{CoreError, Server, json};

/// The most notifications one account has armed at once.
pub const MAX_PER_ACCOUNT: u32 = 16;
/// The shortest silence that fires a timer, in milliseconds.
pub const MIN_SILENCE_MS: u64 = 5_000;
/// The longest silence, in milliseconds: a week.
pub const MAX_SILENCE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// How far ahead a timer may be set, in milliseconds: 30 days.
pub const MAX_AHEAD_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// The most bytes of a timer's name.
pub const MAX_NAME: usize = 64;

/// When a scheduled notification fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum When {
    /// At this time (Unix milliseconds); one already past fires at once.
    At(u64),
    /// Once the account has been silent this long (milliseconds): arming and every extend make it due that long
    /// from then.
    Silence(u64),
}

/// A request to arm (or re-arm) a scheduled notification.
#[derive(Clone, Debug, PartialEq)]
pub struct ScheduleRequest {
    /// The timer's name: 1 to 64 letters, digits, `-`, `_` or `.`, unique per account.
    pub name: String,
    /// When it fires.
    pub when: When,
    /// What it sends, and to whom.
    pub notify: NotifyRequest,
    /// For a silence timer, an ephemeral channel declared in the schema: the account's messages on it in the
    /// timer's space, from any of its devices, extend it as [`Server::extend_scheduled`] does.
    pub extend_on: Option<String>,
}

/// One of an account's armed notifications, as it lists them (without the payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scheduled {
    /// Its name.
    pub name: String,
    /// The space whose members it notifies.
    pub space: SpaceId,
    /// When it fires next (Unix milliseconds), counting the messages on its channel written so far.
    pub due_ms: u64,
    /// The silence that fires it; `None` for a set time.
    pub silence_ms: Option<u64>,
    /// When it was first armed (Unix milliseconds).
    pub created_ms: u64,
    /// The channel whose messages extend it, if any.
    pub extend_on: Option<String>,
}

/// The stored notification: the request but its space, which has a column of its own.
#[derive(Serialize, Deserialize)]
struct Armed {
    /// The recipients; `None` for every active member but the account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    to: Option<Vec<AccountId>>,
    class: NotifyClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    collapse_key: Option<String>,
    /// The sealed payload, hex.
    sealed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    disclosed: Option<Map<String, Json>>,
}

impl Armed {
    fn new(r: &NotifyRequest) -> Self {
        Self {
            to: match &r.to {
                Recipients::Members => None,
                Recipients::Accounts(a) => Some(a.clone()),
            },
            class: r.class,
            collapse_key: r.collapse_key.clone(),
            sealed: json::hex(&r.sealed),
            disclosed: r.disclosed.clone(),
        }
    }

    fn request(self, space: SpaceId) -> Option<NotifyRequest> {
        Some(NotifyRequest {
            space,
            to: self.to.map_or(Recipients::Members, Recipients::Accounts),
            class: self.class,
            collapse_key: self.collapse_key,
            sealed: unhex(&self.sealed)?,
            disclosed: self.disclosed,
        })
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Whether `name` is a valid timer name.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn refuse(kind: ErrorKind, why: &str) -> CoreError {
    CoreError::Refused(kind, why.to_owned())
}

fn ms(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl Scheduled {
    fn from_stored(s: &ScheduledNotify) -> Self {
        Self {
            name: s.name.clone(),
            space: s.space,
            due_ms: u64::try_from(s.due_ms.max(heard_until(s))).unwrap_or(0),
            silence_ms: u64::try_from(s.silence_ms).ok().filter(|&v| v > 0),
            created_ms: u64::try_from(s.created_ms).unwrap_or(0),
            extend_on: s.channel.clone(),
        }
    }
}

/// Until when the messages on a timer's channel keep it quiet: its silence after the last one written (0 without a
/// channel, or not heard since it was armed).
fn heard_until(s: &ScheduledNotify) -> i64 {
    if s.channel.is_some() && s.silence_ms > 0 && s.heard_ms > 0 { s.heard_ms.saturating_add(s.silence_ms) } else { 0 }
}

impl<S: SyncStore> Server<S> {
    /// Arms, or re-arms, the account's scheduled notification `req.name`; returns when it is due (Unix
    /// milliseconds). The notification is checked as [`Server::notify`] checks one from `account` (so `account`
    /// must be an active member of an active space, and so must each recipient). Re-arming replaces what it sends
    /// and when, and wins over a firing it races. At most [`MAX_PER_ACCOUNT`] per account. A channel to extend it
    /// on needs a silence and must be declared in the schema.
    pub async fn schedule_notify(
        &self,
        tenant: TenantId,
        account: AccountId,
        req: ScheduleRequest,
    ) -> Result<u64, CoreError> {
        if !valid_name(&req.name) {
            return Err(refuse(ErrorKind::Invalid, "the name is 1 to 64 letters, digits, '-', '_' or '.'"));
        }
        let now = self.clock.now_ms();
        let (due, silence) = match req.when {
            When::At(at) if at > now.saturating_add(MAX_AHEAD_MS) => {
                return Err(refuse(ErrorKind::Invalid, "fire_at_ms is at most 30 days ahead"));
            }
            When::At(at) => (at, 0),
            When::Silence(s) if !(MIN_SILENCE_MS..=MAX_SILENCE_MS).contains(&s) => {
                return Err(refuse(ErrorKind::Invalid, "silence_ms is 5 seconds to 7 days"));
            }
            When::Silence(s) => (now.saturating_add(s), s),
        };
        if let Some(channel) = &req.extend_on {
            if silence == 0 {
                return Err(refuse(ErrorKind::Invalid, "extend_on needs silence_ms"));
            }
            if !self.schema.as_ref().is_some_and(|s| s.channels.contains_key(channel)) {
                return Err(refuse(ErrorKind::NotFound, &format!("no channel {channel}")));
            }
        }
        // The same checks as a notification sent now; the recipients are found again when it fires.
        self.notice(tenant, Some(account), req.notify.clone(), false).await?;
        let timer = ScheduledNotify {
            tenant,
            account,
            name: req.name,
            space: req.notify.space,
            due_ms: ms(due),
            silence_ms: ms(silence),
            generation: 0,
            created_ms: ms(now),
            payload: serde_json::to_vec(&Armed::new(&req.notify)).unwrap_or_default(),
            channel: req.extend_on,
            heard_ms: 0,
        };
        if !self.store.scheduled_put(&timer, MAX_PER_ACCOUNT).await? {
            return Err(refuse(ErrorKind::Conflict, "this account has 16 scheduled notifications; cancel one first"));
        }
        if timer.channel.is_some() {
            // This node may have taken the channel for one without timers: its next message is written at once.
            // (The gateway tells the other nodes over the bus.)
            self.forget_heard(Some((tenant, account)));
        }
        Ok(due)
    }

    /// Extends one of the account's scheduled notifications (a heartbeat): to `fire_at` when given, else, for a
    /// silence timer, its silence from now. Returns when it is due now (later, when a message on its channel keeps
    /// it quiet longer). `NotFound` when it already fired or was cancelled.
    pub async fn extend_scheduled(
        &self,
        tenant: TenantId,
        account: AccountId,
        name: &str,
        fire_at: Option<u64>,
    ) -> Result<u64, CoreError> {
        let gone = || refuse(ErrorKind::NotFound, "no such scheduled notification: it fired or was cancelled");
        // Against the generation read, so a re-arm in between (a new silence, or a set time) isn't overwritten with
        // a time from the old settings: read again and recompute.
        for _ in 0..4 {
            let timer = self.store.scheduled_get(tenant, account, name).await?.ok_or_else(gone)?;
            let now = self.clock.now_ms();
            let due = match (fire_at, u64::try_from(timer.silence_ms).unwrap_or(0)) {
                (Some(at), _) if at > now.saturating_add(MAX_AHEAD_MS) => {
                    return Err(refuse(ErrorKind::Invalid, "fire_at_ms is at most 30 days ahead"));
                }
                (Some(at), _) => at,
                (None, 0) => return Err(refuse(ErrorKind::Invalid, "this one fires at a set time: give fire_at_ms")),
                (None, silence) => now.saturating_add(silence),
            };
            if self.store.scheduled_extend(tenant, account, name, timer.generation, ms(due)).await? {
                return Ok(due.max(u64::try_from(heard_until(&timer)).unwrap_or(0)));
            }
        }
        Err(refuse(ErrorKind::Retry, "the scheduled notification keeps changing; try again"))
    }

    /// Cancels one of the account's scheduled notifications; whether it was armed.
    pub async fn cancel_scheduled(&self, tenant: TenantId, account: AccountId, name: &str) -> Result<bool, CoreError> {
        Ok(self.store.scheduled_cancel(tenant, account, name).await?)
    }

    /// The account's armed notifications, by name.
    pub async fn scheduled(&self, tenant: TenantId, account: AccountId) -> Result<Vec<Scheduled>, CoreError> {
        Ok(self.store.scheduled_list(tenant, account).await?.iter().map(Scheduled::from_stored).collect())
    }

    /// Fires a timer the timer loop leased: checks it as a notification from its account now, and in one
    /// transaction removes it and queues the notification for the notify worker. Named recipients who have left
    /// the space are passed over, and the space's status (read-only, frozen) doesn't stop it: it was armed while
    /// the space took notifications, and the people left should still hear. It is dropped instead when its
    /// account is no longer an active member, or nobody is left to reach. One whose account was heard on its
    /// channel within its silence doesn't fire: it is moved to its silence after that ([`Fired::Moved`]). A storage
    /// error leaves it to fire when the lease ends.
    pub async fn fire_scheduled(&self, timer: &ScheduledNotify) -> Result<Fired, CoreError> {
        let (t, a) = (timer.tenant, timer.account);
        let now = ms(self.clock.now_ms());
        let quiet_until = heard_until(timer);
        if quiet_until > now {
            // Against the generation leased: an arm or extend since wins, and the firing is moot either way.
            self.store.scheduled_extend(t, a, &timer.name, timer.generation, quiet_until).await?;
            return Ok(Fired::Moved);
        }
        let request = serde_json::from_slice::<Armed>(&timer.payload).ok().and_then(|armed| armed.request(timer.space));
        let notice = match request {
            Some(req) => match self.notice(t, Some(a), req, true).await {
                Ok(n) => Some(n).filter(|n| !n.accounts.is_empty()),
                Err(CoreError::Refused(..)) => None,
                Err(e) => return Err(e),
            },
            None => None,
        };
        let (payload, fired) = match notice {
            Some(n) => (Some(n.to_bytes()), Fired::Sent(n.class)),
            None => (None, Fired::Dropped),
        };
        if self.store.scheduled_fire(t, a, &timer.name, timer.generation, payload, now).await? {
            Ok(fired)
        } else {
            Ok(Fired::Moved)
        }
    }
}

/// What firing a leased timer did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fired {
    /// Its notification, of this class, is queued for the notify worker.
    Sent(NotifyClass),
    /// It was dropped: its account is no longer an active member, or none of its recipients is left.
    Dropped,
    /// It was extended, re-armed or cancelled since the lease, or its account was heard on its channel: nothing
    /// was sent.
    Moved,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked() {
        assert!(valid_name("ride-0193.check_in"));
        assert!(valid_name(&"x".repeat(MAX_NAME)));
        assert!(!valid_name(""));
        assert!(!valid_name(&"x".repeat(MAX_NAME + 1)));
        assert!(!valid_name("has space"));
        assert!(!valid_name("ride/1"));
    }

    #[test]
    fn armed_requests_round_trip() {
        let space = SpaceId::from_bytes([7; 16]);
        let shown: Map<String, Json> = serde_json::from_str(r#"{"title": "Check in"}"#).unwrap();
        for to in [Recipients::Members, Recipients::Accounts(vec![AccountId::new_random()])] {
            let req = NotifyRequest {
                space,
                to,
                class: NotifyClass::Critical,
                collapse_key: Some("ride".into()),
                sealed: vec![0, 1, 0xab, 0xff],
                disclosed: Some(shown.clone()),
            };
            let stored = serde_json::to_vec(&Armed::new(&req)).unwrap();
            let back = serde_json::from_slice::<Armed>(&stored).unwrap().request(space);
            assert_eq!(back, Some(req));
        }
        assert_eq!(unhex("0g"), None);
        assert_eq!(unhex("abc"), None);
    }
}
