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

/// The latest message of each device, per space and channel.
#[derive(Debug, Default, Clone)]
pub(crate) struct Presence(Arc<Mutex<HashMap<Key, HashMap<DeviceId, Ephemeral>>>>);

impl Presence {
    /// Records `e` (a "left" removes the device) and forgets the channel's expired messages, so a channel nobody
    /// reads holds at most one message per device that is still present.
    pub(crate) fn note(&self, e: &Ephemeral, now_ms: u64) {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let devices = map.entry((e.space, e.channel.clone())).or_default();
        devices.retain(|_, old| old.expires_at_ms > now_ms);
        if e.value.is_some() {
            devices.insert(e.device, e.clone());
        } else {
            devices.remove(&e.device);
        }
    }

    /// Forgets everyone (the connection is gone, so what we knew is stale).
    pub(crate) fn clear(&self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clear();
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
        let at = |device, value: Option<Value>, expires_at_ms| Ephemeral {
            space,
            channel: "location".into(),
            device,
            account: AccountId::new_random(),
            value,
            expires_at_ms,
        };
        p.note(&at(a, Some(v.clone()), 100), 0);
        p.note(&at(b, Some(v.clone()), 200), 0);
        assert_eq!(p.get(space, "location", 50).len(), 2);
        assert_eq!(p.get(space, "location", 150).iter().map(|e| e.device).collect::<Vec<_>>(), vec![b], "a expired");
        p.note(&at(b, None, 150), 0);
        assert!(p.get(space, "location", 150).is_empty(), "b left");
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
