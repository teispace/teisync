//! Ephemeral messages (design §6.6): presence, typing, live location. Never stored; seen only while connected.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use prost::Message;
use teisync_foundation::{AccountId, DeviceId, SpaceId, Value};
use teisync_proto::pb::ValueMsg;

/// Another device's ephemeral message.
#[derive(Clone, PartialEq, Debug)]
pub struct Ephemeral {
    /// The space.
    pub space: SpaceId,
    /// The channel, as declared in the schema.
    pub channel: String,
    /// The sending device.
    pub device: DeviceId,
    /// The sending account.
    pub account: AccountId,
    /// What it said; `None` when the device left (disconnected) and its presence should go.
    pub value: Option<Value>,
    /// When to forget it (device clock, Unix milliseconds).
    pub expires_at_ms: u64,
}

/// A value as ephemeral payload bytes.
pub(crate) fn encode(value: Value) -> Vec<u8> {
    ValueMsg::from(value).encode_to_vec()
}

/// The value in payload bytes; `None` for "left" (empty) or bytes that don't decode.
pub(crate) fn decode(payload: &[u8]) -> Option<Value> {
    if payload.is_empty() {
        return None;
    }
    Value::try_from(ValueMsg::decode(payload).ok()?).ok()
}

/// The wall clock presence expires by.
#[derive(Clone)]
pub(crate) struct Now(pub(crate) Arc<dyn teisync_foundation::Clock>);

impl std::fmt::Debug for Now {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Now")
    }
}

type Key = (SpaceId, String);
/// Who sent a message: the account the server stamped, and its device.
type Who = (AccountId, DeviceId);

/// The latest message of each device, per space and channel. A device is keyed with its account, which the server
/// stamps: a device id is the client's to pick, so another account naming the same one can't replace its presence.
/// Also how many other devices watch each channel this device sends on, as last told.
#[derive(Debug, Default, Clone)]
pub(crate) struct Presence(Arc<Mutex<HashMap<Key, HashMap<Who, Ephemeral>>>>, Arc<Mutex<HashMap<Key, u32>>>);

impl Presence {
    /// The server says `n` other devices watch `channel` in `space`.
    pub(crate) fn told(&self, space: SpaceId, channel: String, n: u32) {
        self.1.lock().unwrap_or_else(PoisonError::into_inner).insert((space, channel), n);
    }

    /// How many other devices watch `channel` in `space`, as last told; `None` before the first answer.
    pub(crate) fn watchers(&self, space: SpaceId, channel: &str) -> Option<u32> {
        self.1.lock().unwrap_or_else(PoisonError::into_inner).get(&(space, channel.to_owned())).copied()
    }

    /// Records `e` (a "left" removes the device) and forgets the channel's expired messages, so a channel nobody
    /// reads holds at most one message per device that is still present.
    pub(crate) fn note(&self, e: &Ephemeral, now_ms: u64) {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let devices = map.entry((e.space, e.channel.clone())).or_default();
        devices.retain(|_, old| old.expires_at_ms > now_ms);
        if e.value.is_some() {
            devices.insert((e.account, e.device), e.clone());
        } else {
            devices.remove(&(e.account, e.device));
        }
    }

    /// Forgets everyone, and the watcher counts (the connection is gone, so what we knew is stale).
    pub(crate) fn clear(&self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.1.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }

    /// The devices present in `space` on `channel` at `now_ms`, newest first; expired ones are dropped.
    pub(crate) fn get(&self, space: SpaceId, channel: &str, now_ms: u64) -> Vec<Ephemeral> {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(devices) = map.get_mut(&(space, channel.to_owned())) else { return Vec::new() };
        devices.retain(|_, e| e.expires_at_ms > now_ms);
        let mut out: Vec<Ephemeral> = devices.values().cloned().collect();
        out.sort_by_key(|e| std::cmp::Reverse(e.expires_at_ms));
        out
    }
}

/// One message of a batch sent over HTTP ([`crate::Client::send_ephemeral_http`]).
#[derive(Clone, PartialEq, Debug)]
pub struct EphemeralOut {
    /// The space.
    pub space: SpaceId,
    /// The channel, as declared in the schema.
    pub channel: String,
    /// What to say.
    pub value: Value,
    /// How long receivers keep it, in milliseconds; 0 for the channel's own.
    pub ttl_ms: u32,
}

/// What the server did with one message of an HTTP batch.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Delivery {
    /// Handed to the space's connected members.
    Sent,
    /// A later message in the batch is on the same space and channel; only the newest goes (this one would arrive
    /// stale).
    Superseded,
    /// Over the channel's rate: dropped, as on a socket. The next one replaces it.
    Dropped,
    /// Refused: an undeclared channel, a payload too large, not a member, or no key yet for a private space.
    Refused {
        /// What the caller can do about it.
        kind: teisync_foundation::ErrorKind,
        /// Why, for logs and developers.
        message: String,
    },
}

/// The answer for one message of an HTTP batch, in the order sent.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Published {
    /// What happened to it.
    pub delivery: Delivery,
    /// How many other devices watch the channel now ([`crate::Client::watch`]), when the server could say (sent and
    /// dropped messages): send less often while nobody does.
    pub watchers: Option<u32>,
}

impl Published {
    /// An answer of `delivery`.
    pub const fn new(delivery: Delivery) -> Self {
        Self { delivery, watchers: None }
    }
}

/// While held, this device watches an ephemeral channel ([`crate::Client::watch`]); dropping the last one for a
/// channel stops.
#[derive(Debug)]
#[must_use = "the device stops watching when this is dropped"]
pub struct Watching {
    pub(crate) key: Key,
    pub(crate) watches: Watches,
}

impl Drop for Watching {
    fn drop(&mut self) {
        self.watches.release(&self.key);
    }
}

/// How many [`Watching`] guards each channel has; the engine hears of the first and the last. Holds the
/// background task's commands weakly, so a guard that outlives the client doesn't keep its connection open.
#[derive(Debug, Clone)]
pub(crate) struct Watches {
    held: Arc<Mutex<HashMap<Key, usize>>>,
    cmds: tokio::sync::mpsc::WeakUnboundedSender<crate::Cmd>,
}

impl Watches {
    pub(crate) fn new(cmds: &tokio::sync::mpsc::UnboundedSender<crate::Cmd>) -> Self {
        Self { held: Arc::default(), cmds: cmds.downgrade() }
    }

    fn tell(&self, cmd: crate::Cmd) {
        if let Some(cmds) = self.cmds.upgrade() {
            let _ = cmds.send(cmd);
        }
    }

    pub(crate) fn hold(&self, space: SpaceId, channel: &str) -> Watching {
        let key = (space, channel.to_owned());
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let n = held.entry(key.clone()).or_default();
        *n += 1;
        if *n == 1 {
            self.tell(crate::Cmd::Watch(space, channel.to_owned()));
        }
        Watching { key, watches: self.clone() }
    }

    fn release(&self, key: &Key) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = held.get_mut(key) {
            *n -= 1;
            if *n == 0 {
                held.remove(key);
                self.tell(crate::Cmd::Unwatch(key.0, key.1.clone()));
            }
        }
    }
}

/// `POST /v1/ephemeral`: the server's base URL and the current token, shared by every clone of the client.
#[cfg(feature = "http")]
#[derive(Debug)]
pub(crate) struct Http {
    client: reqwest::Client,
    url: String,
    token: Mutex<String>,
}

#[cfg(feature = "http")]
impl Http {
    pub(crate) fn new(url: &str, token: &str) -> Result<Self, crate::Error> {
        Ok(Self {
            client: crate::http::client()?,
            url: url.trim_end_matches('/').to_owned(),
            token: Mutex::new(token.to_owned()),
        })
    }

    pub(crate) fn set_token(&self, token: &str) {
        token.clone_into(&mut self.token.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Sends the payloads (an `Err` is this message's answer already, and it isn't sent) and reads one answer per
    /// message.
    pub(crate) async fn post(
        &self,
        out: Vec<(EphemeralOut, Result<Vec<u8>, Published>)>,
    ) -> Result<Vec<Published>, crate::Error> {
        let sent: Vec<serde_json::Value> = out
            .iter()
            .filter_map(|(m, p)| p.as_ref().ok().map(|p| (m, p)))
            .map(|(m, payload)| {
                serde_json::json!({
                    "space": m.space.to_string(),
                    "channel": m.channel,
                    "payload": crate::http::hex(payload),
                    "ttl_ms": m.ttl_ms,
                })
            })
            .collect();
        let mut answers = if sent.is_empty() {
            Vec::new().into_iter()
        } else {
            let token = self.token.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let body = serde_json::json!({ "messages": sent });
            let r = self.client.post(format!("{}/v1/ephemeral", self.url)).bearer_auth(token).json(&body).send().await;
            let answer = crate::http::json(r).await?;
            let results = answer.get("results").and_then(|r| r.as_array()).cloned().unwrap_or_default();
            if results.len() != sent.len() {
                return Err(crate::Error::Network("the server's answer doesn't match the batch".into()));
            }
            results
                .into_iter()
                .map(|r| Published {
                    delivery: delivery(&r),
                    watchers: r.get("watchers").and_then(serde_json::Value::as_u64).and_then(|n| u32::try_from(n).ok()),
                })
                .collect::<Vec<_>>()
                .into_iter()
        };
        // As many answers as messages sent (checked above), so `Dropped` is never reached.
        Ok(out
            .into_iter()
            .map(|(_, p)| p.err().or_else(|| answers.next()).unwrap_or(Published::new(Delivery::Dropped)))
            .collect())
    }
}

/// One result of `POST /v1/ephemeral`.
#[cfg(feature = "http")]
fn delivery(r: &serde_json::Value) -> Delivery {
    match r.get("status").and_then(|s| s.as_str()) {
        Some("sent") => Delivery::Sent,
        Some("superseded") => Delivery::Superseded,
        Some("dropped") => Delivery::Dropped,
        _ => Delivery::Refused {
            kind: r
                .get("kind")
                .and_then(|k| k.as_str())
                .and_then(teisync_foundation::ErrorKind::from_code)
                .unwrap_or(teisync_foundation::ErrorKind::Invalid),
            message: r.get("error").and_then(|m| m.as_str()).unwrap_or_default().to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn values_round_trip_and_presence_expires() {
        let v = Value::Map([("lat".to_owned(), Value::F64(27.7)), ("lon".to_owned(), Value::F64(85.3))].into());
        assert_eq!(decode(&encode(v.clone())), Some(v.clone()));
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[0xff, 0xff]), None);

        let p = Presence::default();
        let (space, a, b) = (SpaceId::new_v7(1), DeviceId::new_random(), DeviceId::new_random());
        let ana = AccountId::new_random();
        let at = |device, value: Option<Value>, expires_at_ms| Ephemeral {
            space,
            channel: "location".into(),
            device,
            account: ana,
            value,
            expires_at_ms,
        };
        p.note(&at(a, Some(v.clone()), 100), 0);
        p.note(&at(b, Some(v.clone()), 200), 0);
        assert_eq!(p.get(space, "location", 50).len(), 2);
        assert_eq!(p.get(space, "location", 150).iter().map(|e| e.device).collect::<Vec<_>>(), vec![b], "a expired");
        // Another account naming b's device id is someone else: it neither replaces b nor makes b leave.
        let other = Ephemeral { account: AccountId::new_random(), ..at(b, None, 150) };
        p.note(&other, 0);
        p.note(&Ephemeral { value: Some(v.clone()), ..other }, 0);
        assert_eq!(p.get(space, "location", 150).iter().filter(|e| e.account == ana).count(), 1);
        p.note(&at(b, None, 150), 0);
        assert_eq!(p.get(space, "location", 150).iter().filter(|e| e.account == ana).count(), 0, "b left");
        p.clear();
        p.note(&at(a, Some(v.clone()), 900), 0);
        p.clear();

        assert!(p.get(space, "typing", 0).is_empty() && p.get(space, "location", 0).is_empty());
        // A channel nobody reads keeps only messages that haven't expired: devices that came and went are dropped
        // as new messages arrive.
        for i in 0..1000 {
            p.note(&at(DeviceId::new_random(), Some(v.clone()), 1000 + i), 1000 + i);
        }
        let held = p.0.lock().unwrap().values().map(HashMap::len).sum::<usize>();
        assert_eq!(held, 1, "only the last device's message is still current");
    }
}
