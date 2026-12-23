//! Notifications (design §14.2 B6): a member, or the app's backend, asks the server to push a notification to some
//! of a space's members. The payload is sealed on the device (`seal_for_space`) and opened by the recipients'
//! notification extensions with the space's notify subkey: the server stores and forwards it, never reads it. An app
//! may add a few plaintext fields (`disclosed`) that the push itself shows, such as a Live Activity's state.
//!
//! [`Server::notify`](crate::Server::notify) checks the request and queues a [`Notice`]; the notify worker (in the
//! server binary) leases it, finds each recipient's push targets and sends it through the platform adapters,
//! retrying what failed.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use teisync_foundation::{AccountId, DeviceId, ErrorKind, SpaceId};

use crate::CoreError;

/// The most bytes of a sealed payload: what fits an APNs push (4 KB) once encoded, with room for the rest.
pub const MAX_SEALED: usize = 2048;
/// The most bytes of the disclosed fields, as JSON.
pub const MAX_DISCLOSED: usize = 512;
/// The most recipients one notification names (or a space's members it reaches).
pub const MAX_RECIPIENTS: usize = 1000;
/// The most bytes of a collapse key.
pub const MAX_COLLAPSE_KEY: usize = 64;

/// How urgent a notification is; the adapters map it to each platform's priority and interruption level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NotifyClass {
    /// Breaks through Focus and silent mode where the app is allowed to (SOS, crash alerts).
    Critical,
    /// Shown at once, through Focus where the user allows it (arrivals, chat mentions).
    TimeSensitive,
    /// An ordinary notification.
    Normal,
    /// A silent wake-up for the app to sync; at most one per device every [`BACKGROUND_EVERY_MS`].
    Background,
}

impl NotifyClass {
    /// Its name, as in the API (`critical`, `time_sensitive`, `normal`, `background`): a fixed word, fit for a
    /// metric label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::TimeSensitive => "time_sensitive",
            Self::Normal => "normal",
            Self::Background => "background",
        }
    }
}

/// How often a device may be woken by a background notification (the platforms throttle more than that).
pub const BACKGROUND_EVERY_MS: u64 = 15 * 60 * 1000;

/// Who a notification goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipients {
    /// Every active member but the sender.
    Members,
    /// These accounts, each an active member.
    Accounts(Vec<AccountId>),
}

/// A request to notify members of a space.
#[derive(Clone, Debug, PartialEq)]
pub struct NotifyRequest {
    /// The space whose members are notified.
    pub space: SpaceId,
    /// Who.
    pub to: Recipients,
    /// How urgent.
    pub class: NotifyClass,
    /// Notifications with the same key replace each other on the device (a ride's progress, say).
    pub collapse_key: Option<String>,
    /// The sealed payload; empty only for a background notification.
    pub sealed: Vec<u8>,
    /// Plaintext fields the push shows as they are (strings, numbers and booleans).
    pub disclosed: Option<Map<String, Json>>,
}

/// A queued notification, as the notify worker reads it back: what to send, to whom, and what was sent already.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Notice {
    /// Its id (a UUIDv7): every push of it carries it, so a receiver can tell repeats apart.
    pub id: String,
    /// The space.
    pub space: SpaceId,
    /// The member who sent it; `None` when the app's backend did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<AccountId>,
    /// The recipients.
    pub accounts: Vec<AccountId>,
    /// How urgent.
    pub class: NotifyClass,
    /// Replaces earlier notifications with the same key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collapse_key: Option<String>,
    /// The sealed payload, base64 (standard, padded): what every push carries.
    pub sealed: String,
    /// Plaintext fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosed: Option<Map<String, Json>>,
    /// When it was asked for (Unix milliseconds).
    pub created_ms: u64,
    /// The targets it reached (or gave up on) already, as `(device, target id)`: a retry skips them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub done: Vec<(DeviceId, String)>,
    /// A scheduled notification firing, not one asked for at once.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scheduled: bool,
    /// What became of it per recipient and platform, for the `notify.sent` and `notify.failed` events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reach: Vec<Reach>,
    /// Leases spent only waiting for a full event feed to take its events: they don't count as attempts.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub held: u32,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's `skip_serializing_if` passes a reference
const fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// What became of a notification for one recipient on one platform: what its `notify.sent` or `notify.failed`
/// event says, once every push there is final.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reach {
    /// The recipient.
    pub account: AccountId,
    /// The platform (`apns`, `apns_sandbox`, `fcm`, `webpush`); empty for a recipient with no push target.
    pub platform: String,
    /// Whether a push there went through.
    pub sent: bool,
    /// Why the last push there that didn't go through didn't: `gone`, `refused`, `gave_up`, `no_sender` or
    /// `no_targets`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Whether its event was written.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reported: bool,
}

impl Notice {
    /// The stored form.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// From the stored form; `None` when it doesn't parse (written by a newer server, or damaged).
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        serde_json::from_slice(b).ok()
    }
}

/// Checks a request's own fields (not who may send it).
pub(crate) fn check(r: &NotifyRequest) -> Result<(), CoreError> {
    let bad = |why: &str| Err(CoreError::Refused(ErrorKind::Invalid, why.to_owned()));
    if r.sealed.len() > MAX_SEALED {
        return bad("the sealed payload is at most 2048 bytes");
    }
    if r.sealed.is_empty() && r.class != NotifyClass::Background && r.disclosed.is_none() {
        return bad("a notification carries a sealed payload or disclosed fields");
    }
    // Printable ASCII: it goes in APNs and Web Push headers, and in JSON without growing past what a push holds.
    let key_ok = |k: &String| (1..=MAX_COLLAPSE_KEY).contains(&k.len()) && k.bytes().all(|b| (0x20..0x7f).contains(&b));
    if r.collapse_key.as_ref().is_some_and(|k| !key_ok(k)) {
        return bad("the collapse key is 1 to 64 printable ASCII characters");
    }
    if let Some(d) = &r.disclosed {
        if d.values().any(|v| !(v.is_string() || v.is_number() || v.is_boolean())) {
            return bad("disclosed fields are strings, numbers or booleans");
        }
        if serde_json::to_vec(d).map_or(usize::MAX, |b| b.len()) > MAX_DISCLOSED {
            return bad("the disclosed fields are at most 512 bytes as JSON");
        }
    }
    if let Recipients::Accounts(a) = &r.to
        && (a.is_empty() || a.len() > MAX_RECIPIENTS)
    {
        return bad("name 1 to 1000 recipients");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> NotifyRequest {
        NotifyRequest {
            space: SpaceId::from_bytes([7; 16]),
            to: Recipients::Members,
            class: NotifyClass::Critical,
            collapse_key: None,
            sealed: vec![1; 64],
            disclosed: None,
        }
    }

    #[test]
    fn class_names_are_the_api_names() {
        use NotifyClass::{Background, Critical, Normal, TimeSensitive};
        for c in [Critical, TimeSensitive, Normal, Background] {
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
        }
    }

    #[test]
    fn requests_are_checked() {
        assert!(check(&req()).is_ok());
        assert!(check(&NotifyRequest { sealed: vec![0; MAX_SEALED + 1], ..req() }).is_err());
        for key in ["", "a\u{1}b", "ride\n", "é", &"k".repeat(MAX_COLLAPSE_KEY + 1)] {
            assert!(check(&NotifyRequest { collapse_key: Some(key.into()), ..req() }).is_err(), "{key:?}");
        }
        let printable = "ride 12: \"sos\" \\ ~".to_owned();
        assert!(check(&NotifyRequest { collapse_key: Some(printable), ..req() }).is_ok());
        assert!(check(&NotifyRequest { sealed: vec![], ..req() }).is_err(), "nothing to show");
        assert!(check(&NotifyRequest { sealed: vec![], class: NotifyClass::Background, ..req() }).is_ok());
        let shown: Map<String, Json> = serde_json::from_str(r#"{"eta_min": 4, "title": "Arriving"}"#).unwrap();
        assert!(check(&NotifyRequest { sealed: vec![], disclosed: Some(shown), ..req() }).is_ok());
        let nested: Map<String, Json> = serde_json::from_str(r#"{"a": {"b": 1}}"#).unwrap();
        assert!(check(&NotifyRequest { disclosed: Some(nested), ..req() }).is_err());
        let big: Map<String, Json> = [("t".to_owned(), Json::from("x".repeat(600)))].into_iter().collect();
        assert!(check(&NotifyRequest { disclosed: Some(big), ..req() }).is_err());
        assert!(check(&NotifyRequest { collapse_key: Some(String::new()), ..req() }).is_err());
        assert!(check(&NotifyRequest { to: Recipients::Accounts(vec![]), ..req() }).is_err());
        let many = vec![AccountId::new_random(); MAX_RECIPIENTS + 1];
        assert!(check(&NotifyRequest { to: Recipients::Accounts(many), ..req() }).is_err());
    }

    #[test]
    fn notices_round_trip() {
        let n = Notice {
            id: "0193".into(),
            space: SpaceId::from_bytes([7; 16]),
            from: Some(AccountId::new_random()),
            accounts: vec![AccountId::new_random()],
            class: NotifyClass::TimeSensitive,
            collapse_key: Some("ride".into()),
            sealed: "00ff".into(),
            disclosed: None,
            created_ms: 5,
            done: vec![(DeviceId::new_random(), "app".into())],
            scheduled: true,
            held: 2,
            reach: vec![Reach {
                account: AccountId::new_random(),
                platform: "fcm".into(),
                sent: false,
                reason: Some("gone".into()),
                reported: true,
            }],
        };
        assert_eq!(Notice::from_bytes(&n.to_bytes()), Some(n.clone()));
        assert_eq!(Notice::from_bytes(b"not json"), None);
        // One stored before these fields existed still reads.
        let mut old: serde_json::Value = serde_json::from_slice(&n.to_bytes()).unwrap();
        let o = old.as_object_mut().unwrap();
        o.remove("scheduled");
        o.remove("reach");
        o.remove("held");
        let read = Notice::from_bytes(&serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!((read.scheduled, read.reach.len(), read.held), (false, 0, 0));
    }
}
