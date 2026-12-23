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
/// The last seq kept from each device on each channel, and until when it is remembered.
type Last = HashMap<(Key, Who), (u64, u64)>;

/// How long the last seq kept from a device is remembered past its message, so a message overtaken on the way
/// can't bring an old position back after the device left or its message lapsed.
const LATE_WINDOW_MS: u64 = 5 * 60 * 1000;

/// The latest message of each device, per space and channel. A device is keyed with its account, which the server
/// stamps: a device id is the client's to pick, so another account naming the same one can't replace its presence.
/// Also how many other devices watch each channel this device sends on, as last told, and the last seq kept from
/// each device.
#[derive(Debug, Default, Clone)]
pub(crate) struct Presence(
    Arc<Mutex<HashMap<Key, HashMap<Who, Ephemeral>>>>,
    Arc<Mutex<HashMap<Key, u32>>>,
    Arc<Mutex<Last>>,
);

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
    ///
    /// `seq` is the sender's order (0: none): a message not above the last one kept from that device is late (a
    /// batch posted over HTTP can overtake the one before) and is dropped. The last seq outlives the device's
    /// presence by [`LATE_WINDOW_MS`], so a late message can't bring it back after it left. Returns whether `e` was
    /// kept.
    pub(crate) fn note(&self, e: &Ephemeral, seq: u64, now_ms: u64) -> bool {
        let key = (e.space, e.channel.clone());
        let who = (e.account, e.device);
        if seq != 0 {
            let mut last = self.2.lock().unwrap_or_else(PoisonError::into_inner);
            last.retain(|_, (_, until)| *until > now_ms);
            let k = (key.clone(), who);
            if last.get(&k).is_some_and(|(kept, _)| *kept >= seq) {
                return false;
            }
            last.insert(k, (seq, e.expires_at_ms.max(now_ms).saturating_add(LATE_WINDOW_MS)));
        }
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let devices = map.entry(key).or_default();
        devices.retain(|_, old| old.expires_at_ms > now_ms);
        if e.value.is_some() {
            devices.insert(who, e.clone());
        } else {
            devices.remove(&who);
        }
        true
    }

    /// Forgets everyone, and the watcher counts (the connection is gone, so what we knew is stale). The last seqs
    /// stay: a late message is as late after a reconnect.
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

/// The order of this device's ephemeral messages (one sequence for all its channels): its clock in milliseconds,
/// or one more than the last when that is ahead (a clock set back). A floor kept in the store, raised a minute ahead
/// at a time, keeps it rising across restarts; the connection and HTTP share it.
#[derive(Debug, Clone)]
pub(crate) struct Seqs(Arc<Mutex<(u64, u64)>>);

/// How far ahead of the seqs used the stored floor is set, so it is written at most about once a minute.
const FLOOR_AHEAD_MS: u64 = 60_000;

impl Seqs {
    /// Seqs starting above `floor` (the store's).
    pub(crate) fn new(floor: u64) -> Self {
        Self(Arc::new(Mutex::new((floor, floor))))
    }

    /// The seq for a message the app made at `at_ms` (0: now, `now_ms`): `at_ms` as it is, so a batch sent again
    /// keeps its place; else the clock, or one more than the last. Also a new floor to store, when the seq reached
    /// the stored one.
    pub(crate) fn next(&self, at_ms: u64, now_ms: u64) -> (u64, Option<u64>) {
        let mut s = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (last, floor) = &mut *s;
        let seq = if at_ms != 0 { at_ms } else { now_ms.max(last.saturating_add(1)) };
        *last = (*last).max(seq);
        if *last >= *floor {
            *floor = last.saturating_add(FLOOR_AHEAD_MS);
            return (seq, Some(*floor));
        }
        (seq, None)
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
    /// When the app made it (this device's clock, Unix milliseconds; 0: when sent). It orders the message, so a
    /// batch sent again after a failure keeps its place rather than overtaking what was sent since.
    pub at_ms: u64,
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

/// Copies of a message sealed for share links: `(link id, sealed copy)`.
pub(crate) type Copies = Vec<([u8; 16], Vec<u8>)>;

/// One message of an HTTP batch as it goes: its seq, its payload (an `Err` is its answer already, and it isn't
/// sent), and its copies for share links.
#[cfg(feature = "http")]
pub(crate) type Sending = (EphemeralOut, u64, Result<Vec<u8>, Published>, Copies);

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

    /// The HTTP client, the server's base URL and the current token, for the other HTTP calls that need no
    /// account keys (scheduled notifications).
    pub(crate) fn api(&self) -> crate::scheduled::Api {
        let token = self.token.lock().unwrap_or_else(PoisonError::into_inner).clone();
        crate::scheduled::Api { http: self.client.clone(), url: self.url.clone(), token }
    }

    /// Sends the payloads (an `Err` is this message's answer already, and it isn't sent) and reads one answer per
    /// message.
    pub(crate) async fn post(&self, out: Vec<Sending>) -> Result<Vec<Published>, crate::Error> {
        let sent: Vec<serde_json::Value> = out
            .iter()
            .filter_map(|(m, seq, p, links)| p.as_ref().ok().map(|p| (m, seq, p, links)))
            .map(|(m, seq, payload, links)| {
                let mut msg = serde_json::json!({
                    "space": m.space.to_string(),
                    "channel": m.channel,
                    "payload": crate::http::hex(payload),
                    "ttl_ms": m.ttl_ms,
                    "seq": seq,
                });
                // Only with a live share link: a server from before them refuses the field.
                if !links.is_empty() {
                    msg["links"] = links
                        .iter()
                        .map(
                            |(id, p)| serde_json::json!({ "id": crate::http::hex(id), "payload": crate::http::hex(p) }),
                        )
                        .collect();
                }
                msg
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
            .map(|(_, _, p, _)| p.err().or_else(|| answers.next()).unwrap_or(Published::new(Delivery::Dropped)))
            .collect())
    }
}

#[cfg(feature = "http")]
impl Http {
    /// `POST /v1/spaces/{space}/requests`: `true` when the request is stored, `false` when the account is in already.
    pub(crate) async fn ask_to_join(&self, space: SpaceId) -> Result<bool, crate::Error> {
        let token = self.token.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let url = format!("{}/v1/spaces/{space}/requests", self.url);
        let r = self.client.post(url).bearer_auth(token).send().await;
        let status = r.as_ref().map(reqwest::Response::status).ok();
        crate::http::json(r).await?;
        Ok(status == Some(reqwest::StatusCode::ACCEPTED))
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
        p.note(&at(a, Some(v.clone()), 100), 0, 0);
        p.note(&at(b, Some(v.clone()), 200), 0, 0);
        assert_eq!(p.get(space, "location", 50).len(), 2);
        assert_eq!(p.get(space, "location", 150).iter().map(|e| e.device).collect::<Vec<_>>(), vec![b], "a expired");
        // Another account naming b's device id is someone else: it neither replaces b nor makes b leave.
        let other = Ephemeral { account: AccountId::new_random(), ..at(b, None, 150) };
        p.note(&other, 0, 0);
        p.note(&Ephemeral { value: Some(v.clone()), ..other }, 0, 0);
        assert_eq!(p.get(space, "location", 150).iter().filter(|e| e.account == ana).count(), 1);
        p.note(&at(b, None, 150), 0, 0);
        assert_eq!(p.get(space, "location", 150).iter().filter(|e| e.account == ana).count(), 0, "b left");
        p.clear();
        p.note(&at(a, Some(v.clone()), 900), 0, 0);
        p.clear();

        assert!(p.get(space, "typing", 0).is_empty() && p.get(space, "location", 0).is_empty());
        // A channel nobody reads keeps only messages that haven't expired: devices that came and went are dropped
        // as new messages arrive.
        for i in 0..1000 {
            p.note(&at(DeviceId::new_random(), Some(v.clone()), 1000 + i), 0, 1000 + i);
        }
        let held = p.0.lock().unwrap().values().map(HashMap::len).sum::<usize>();
        assert_eq!(held, 1, "only the last device's message is still current");
    }

    #[test]
    fn late_messages_are_dropped_and_seqs_keep_rising() {
        let p = Presence::default();
        let space = SpaceId::new_v7(1);
        let (ana, phone) = (AccountId::new_random(), DeviceId::new_random());
        let at = |value: &str| Ephemeral {
            space,
            channel: "location".into(),
            device: phone,
            account: ana,
            value: Some(Value::from(value)),
            expires_at_ms: 10_000,
        };
        assert!(p.note(&at("27.70"), 5, 0));
        assert!(!p.note(&at("27.60"), 3, 0), "older than the last kept");
        assert!(!p.note(&at("27.65"), 5, 0), "not above it");
        assert_eq!(p.get(space, "location", 0)[0].value, Some(Value::from("27.70")));
        assert!(p.note(&at("27.80"), 6, 0));
        assert!(p.note(&at("27.90"), 0, 0), "no order: always kept");
        assert_eq!(p.get(space, "location", 0)[0].value, Some(Value::from("27.90")));

        let seqs = Seqs::new(0);
        assert_eq!(seqs.next(0, 1_000), (1_000, Some(61_000)), "the first one stores a floor a minute ahead");
        assert_eq!(seqs.next(0, 1_000), (1_001, None), "the same millisecond");
        assert_eq!(seqs.next(0, 500), (1_002, None), "a clock set back");
        assert_eq!(seqs.next(700, 5_000), (700, None), "a message the app stamped keeps its time");
        assert_eq!(seqs.next(0, 5_000), (5_000, None));
        assert_eq!(seqs.next(0, 61_000), (61_000, Some(121_000)));
        // After a restart with the clock set back, the stored floor keeps it rising.
        let restarted = Seqs::new(121_000);
        assert_eq!(restarted.next(0, 2_000).0, 121_001);

        // The last seq outlives a "left" and the message's lapse: a late message stays dropped.
        assert!(p.note(&at("27.95"), 9, 100));
        assert!(p.note(&Ephemeral { value: None, ..at("") }, 0, 100), "left");
        p.clear();
        assert!(!p.note(&at("27.10"), 8, 20_000), "late, after it left and lapsed");
        assert!(p.note(&at("27.99"), 10, 20_000));
    }
}
