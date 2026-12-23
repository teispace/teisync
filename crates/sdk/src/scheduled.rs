//! Scheduled notifications (#181, design §14.2 B6): an alert the server holds and sends later, at a set time or once
//! this account's devices stop checking in (a dead-man's switch), so it goes out even when the phone that armed it
//! has died.
//!
//! [`crate::Client::schedule_notify`] arms or re-arms a timer by a name the app picks; any of the account's devices
//! extends ([`crate::Client::extend_scheduled`]), cancels ([`crate::Client::cancel_scheduled`]) or lists
//! ([`crate::Client::scheduled`]) it by that name. The payload is sealed on this device for the members of a private
//! space ([`crate::Client::seal_for_space`]), so the server and the push services relay what they can't read.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::{Map, Value as Json, json};
use teisync_foundation::{AccountId, SpaceId, Value};

use crate::Error;
use crate::http::{hex, json as answer};

/// The most bytes of a timer's name.
pub const MAX_SCHEDULED_NAME: usize = 64;

/// Who a notification goes to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum NotifyTo {
    /// Every active member of the space but this account.
    #[default]
    Members,
    /// These accounts (1 to 1000), each an active member of the space.
    Accounts(Vec<AccountId>),
}

/// How urgent a notification is; the server maps it to each platform's priority and interruption level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotifyClass {
    /// Breaks through Focus and silent mode where the app is allowed to (SOS, crash alerts).
    Critical,
    /// Shown at once, through Focus where the user allows it (arrivals, check-ins).
    TimeSensitive,
    /// An ordinary notification.
    #[default]
    Normal,
    /// A silent wake-up for the app to sync; it may carry nothing.
    Background,
}

impl NotifyClass {
    /// The server's name for it.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::TimeSensitive => "time_sensitive",
            Self::Normal => "normal",
            Self::Background => "background",
        }
    }
}

/// What a notification carries and who gets it. Printed without the payload or the disclosed values.
#[derive(Clone, Default, PartialEq)]
pub struct Notice {
    /// Who gets it.
    pub to: NotifyTo,
    /// How urgent.
    pub class: NotifyClass,
    /// Replaces earlier notifications with the same key on the device (1 to 64 bytes).
    pub collapse_key: Option<String>,
    /// What the recipients' app opens (empty for none). In a private space it is sealed here for the space's
    /// members with `label`, `sign_label` and `context`, as [`crate::Client::seal_for_space`] seals; the recipients
    /// open it with [`crate::Client::open_sealed`] or, in a notification extension, [`crate::keys::open_notice_with`].
    /// In any other space it goes as given, and the server and the push service can read it. At most 1,924 bytes
    /// (2,048 sealed).
    pub payload: Vec<u8>,
    /// The seal's purpose label (`myapp/v1/alert`), needed for a payload in a private space.
    pub label: String,
    /// The seal's signature label; empty for the default. Set it only to keep a format that already exists.
    pub sign_label: String,
    /// What the payload is about (an alert id), bound into the seal; the opener passes the same.
    pub context: Vec<u8>,
    /// Plaintext fields the push itself shows, such as a Live Activity's state: text, numbers or booleans, at most
    /// 512 bytes as JSON. The server and the push service read them.
    pub disclosed: BTreeMap<String, Value>,
}

impl std::fmt::Debug for Notice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notice")
            .field("to", &self.to)
            .field("class", &self.class)
            .field("collapse_key", &self.collapse_key)
            .field("payload_bytes", &self.payload.len())
            .field("label", &self.label)
            .field("disclosed", &self.disclosed.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// When a scheduled notification fires.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FireWhen {
    /// At this time (Unix milliseconds, at most 30 days ahead); one already past fires at once.
    At(u64),
    /// Once the account's devices have been silent this long (5 seconds to 7 days): arming and every
    /// [`crate::Client::extend_scheduled`] make it due that long from then.
    Silence(Duration),
    /// As [`FireWhen::Silence`], and the account's messages on `channel` in the timer's space count as extends:
    /// whatever [`crate::Client::send`] or [`crate::Client::send_ephemeral_http`] sends there from any of its
    /// devices (a rider's live location), so the app needn't send heartbeats too. Another account's messages don't
    /// count. A message counts once the server has written it, within a quarter of the silence (at most 30 s), so
    /// send at least every half of the silence. The channel must be declared in the schema.
    SilenceOn {
        /// How long a silence fires it (5 seconds to 7 days).
        silence: Duration,
        /// The ephemeral channel whose messages extend it.
        channel: String,
    },
}

/// One of the account's armed notifications, as [`crate::Client::scheduled`] lists it (without what it sends).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scheduled {
    /// Its name.
    pub name: String,
    /// The space whose members it notifies.
    pub space: SpaceId,
    /// When it fires next (Unix milliseconds, the server's clock).
    pub due_ms: u64,
    /// The silence that fires it, in milliseconds; `None` for a set time.
    pub silence_ms: Option<u64>,
    /// When it was first armed (Unix milliseconds).
    pub created_ms: u64,
    /// The ephemeral channel whose messages extend it ([`FireWhen::SilenceOn`]), if any.
    pub extend_on: Option<String>,
}

fn bad(why: &'static str) -> Error {
    Error::NotConfigured(why)
}

/// Checks a timer's name as the server does, and refuses the two that can't be a path segment.
pub(crate) fn check_name(name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= MAX_SCHEDULED_NAME
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && name != "."
        && name != "..";
    if ok { Ok(()) } else { Err(bad("a timer's name is 1 to 64 letters, digits, '-', '_' or '.'")) }
}

/// The disclosed fields as JSON: text, numbers or booleans.
fn disclosed(fields: &BTreeMap<String, Value>) -> Result<Option<Map<String, Json>>, Error> {
    if fields.is_empty() {
        return Ok(None);
    }
    let mut out = Map::new();
    for (k, v) in fields {
        let v = match v {
            Value::Bool(b) => Json::Bool(*b),
            Value::I64(n) => Json::from(*n),
            Value::F64(x) => {
                serde_json::Number::from_f64(*x).map(Json::Number).ok_or_else(|| bad("a disclosed number is finite"))?
            }
            Value::Text(s) => Json::String(s.clone()),
            _ => return Err(bad("disclosed fields are text, numbers or booleans")),
        };
        out.insert(k.clone(), v);
    }
    Ok(Some(out))
}

/// The body of `POST /v1/spaces/{space}/notify`, with the payload as it goes (sealed already in a private space):
/// what a scheduled notification sends too.
pub(crate) fn notify_body(notice: &Notice, payload: &[u8]) -> Result<Json, Error> {
    let to = match &notice.to {
        NotifyTo::Members => json!("members"),
        NotifyTo::Accounts(a) => Json::Array(a.iter().map(|a| Json::String(a.to_string())).collect()),
    };
    let mut body = json!({ "to": to, "class": notice.class.as_str(), "sealed": hex(payload) });
    if let Some(key) = &notice.collapse_key {
        body["collapse_key"] = json!(key);
    }
    if let Some(d) = disclosed(&notice.disclosed)? {
        body["disclosed"] = Json::Object(d);
    }
    Ok(body)
}

/// The body of `PUT /v1/scheduled/{name}`, with the payload as it goes (sealed already in a private space).
pub(crate) fn arm_body(space: SpaceId, when: FireWhen, notice: &Notice, payload: &[u8]) -> Result<Json, Error> {
    let mut body = notify_body(notice, payload)?;
    body["space"] = json!(space.to_string());
    match when {
        FireWhen::At(ms) => body["fire_at_ms"] = json!(ms),
        FireWhen::Silence(d) => body["silence_ms"] = json!(millis(d)),
        FireWhen::SilenceOn { channel, .. } if channel.is_empty() => {
            return Err(bad("FireWhen::SilenceOn needs a channel"));
        }
        FireWhen::SilenceOn { silence, channel } => {
            body["silence_ms"] = json!(millis(silence));
            body["extend_on"] = json!({ "channel": channel });
        }
    }
    Ok(body)
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn due(v: &Json) -> Result<u64, Error> {
    v.get("due_ms").and_then(Json::as_u64).ok_or_else(|| Error::Server {
        status: 502,
        message: "the server sent no due time".into(),
        kind: None,
        retry_after_ms: None,
    })
}

/// The server's URL and token, and the HTTP client.
pub(crate) struct Api {
    pub(crate) http: reqwest::Client,
    pub(crate) url: String,
    pub(crate) token: String,
}

impl Api {
    fn at(&self, name: &str) -> String {
        format!("{}/v1/scheduled/{name}", self.url)
    }

    pub(crate) async fn arm(&self, name: &str, body: &Json) -> Result<u64, Error> {
        check_name(name)?;
        due(&answer(self.http.put(self.at(name)).bearer_auth(&self.token).json(body).send().await).await?)
    }

    pub(crate) async fn extend(&self, name: &str, fire_at_ms: Option<u64>) -> Result<u64, Error> {
        check_name(name)?;
        let body = fire_at_ms.map_or_else(|| json!({}), |at| json!({ "fire_at_ms": at }));
        let url = format!("{}/extend", self.at(name));
        due(&answer(self.http.post(url).bearer_auth(&self.token).json(&body).send().await).await?)
    }

    pub(crate) async fn cancel(&self, name: &str) -> Result<bool, Error> {
        check_name(name)?;
        match answer(self.http.delete(self.at(name)).bearer_auth(&self.token).send().await).await {
            Ok(_) => Ok(true),
            Err(Error::Server { status: 404, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(crate) async fn list(&self) -> Result<Vec<Scheduled>, Error> {
        let url = format!("{}/v1/scheduled", self.url);
        let out = answer(self.http.get(url).bearer_auth(&self.token).send().await).await?;
        let list = out.get("scheduled").and_then(Json::as_array).ok_or_else(|| Error::Server {
            status: 502,
            message: "the server sent no list".into(),
            kind: None,
            retry_after_ms: None,
        })?;
        Ok(list
            .iter()
            .filter_map(|s| {
                Some(Scheduled {
                    name: s.get("name")?.as_str()?.to_owned(),
                    space: s.get("space")?.as_str()?.parse().ok()?,
                    due_ms: s.get("due_ms")?.as_u64()?,
                    silence_ms: s.get("silence_ms").and_then(Json::as_u64),
                    created_ms: s.get("created_ms")?.as_u64()?,
                    extend_on: s
                        .get("extend_on")
                        .and_then(|e| e.get("channel"))
                        .and_then(Json::as_str)
                        .map(str::to_owned),
                })
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn space() -> SpaceId {
        SpaceId::from_bytes([7; 16])
    }

    #[test]
    fn names_are_checked_as_the_server_checks_them() {
        for ok in ["ride-1", "a", "check_in.2", &"x".repeat(64)] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "a b", "ride?x", "é", &"x".repeat(65)] {
            assert_eq!(check_name(bad).unwrap_err().kind(), crate::ErrorKind::Invalid, "{bad:?}");
        }
    }

    #[test]
    fn the_body_names_the_space_recipients_and_when() {
        let bo = AccountId::from_bytes([2; 16]);
        let notice = Notice {
            to: NotifyTo::Accounts(vec![bo]),
            class: NotifyClass::Critical,
            collapse_key: Some("ride".into()),
            payload: b"plain".to_vec(),
            disclosed: [("kind".to_owned(), Value::from("ride_silent")), ("eta".to_owned(), Value::I64(12))].into(),
            ..Notice::default()
        };
        let silent = arm_body(space(), FireWhen::Silence(Duration::from_secs(300)), &notice, &[0xc0, 0xff]).unwrap();
        assert_eq!(
            silent,
            json!({ "space": space().to_string(), "to": [bo.to_string()], "class": "critical", "sealed": "c0ff",
                "collapse_key": "ride", "disclosed": { "eta": 12, "kind": "ride_silent" }, "silence_ms": 300_000 })
        );
        let on = FireWhen::SilenceOn { silence: Duration::from_secs(120), channel: "location".into() };
        let on = arm_body(space(), on, &Notice::default(), &[]).unwrap();
        assert_eq!(
            (on["silence_ms"].as_u64(), on["extend_on"].clone()),
            (Some(120_000), json!({ "channel": "location" }))
        );
        let none = FireWhen::SilenceOn { silence: Duration::from_secs(120), channel: String::new() };
        assert_eq!(arm_body(space(), none, &Notice::default(), &[]).unwrap_err().kind(), crate::ErrorKind::Invalid);
        let at = arm_body(space(), FireWhen::At(42), &Notice::default(), &[]).unwrap();
        assert_eq!(
            at,
            json!({ "space": space().to_string(), "to": "members", "class": "normal", "sealed": "", "fire_at_ms": 42 })
        );
        let classes = [NotifyClass::TimeSensitive, NotifyClass::Background];
        let names: Vec<_> = classes.iter().map(|c| c.as_str()).collect();
        assert_eq!(names, ["time_sensitive", "background"]);
    }

    #[test]
    fn disclosed_fields_are_flat() {
        let with = |v: Value| Notice { disclosed: [("x".to_owned(), v)].into(), ..Notice::default() };
        for v in [Value::Bytes(vec![1]), Value::Null, Value::List(vec![]), Value::F64(f64::NAN)] {
            let e = arm_body(space(), FireWhen::At(1), &with(v.clone()), &[]).unwrap_err();
            assert_eq!(e.kind(), crate::ErrorKind::Invalid, "{v:?}");
        }
        let ok = arm_body(space(), FireWhen::At(1), &with(Value::Bool(true)), &[]).unwrap();
        assert_eq!(ok["disclosed"], json!({ "x": true }));
    }

    #[test]
    fn a_notice_prints_without_its_payload_or_disclosed_values() {
        let notice = Notice {
            payload: b"rider down at km 12".to_vec(),
            disclosed: [("where".to_owned(), Value::from("the north road"))].into(),
            ..Notice::default()
        };
        let shown = format!("{notice:?}");
        assert!(!shown.contains("rider down") && !shown.contains("north road"), "{shown}");
        assert!(shown.contains("where"), "{shown}");
    }
}
