//! Topics, events, deliveries and the binary frame shared backends carry.

use std::fmt::{self, Write as _};

use bytes::Bytes;
use teisync_foundation::{AccountId, Seq, SpaceId, TenantId};

use crate::BusError;

/// The largest change carried inline in a [`BusEvent`], in bytes (design §4.5: "the change itself when under 4 KB,
/// otherwise a `Poke`"). Anything larger is published as a poke and receivers pull it from storage.
pub const MAX_INLINE_PAYLOAD: usize = 4096;

/// The version byte that starts every encoded frame ([`BusEvent::encode_frame`]).
pub const FRAME_VERSION: u8 = 1;

/// Frame header: version byte plus big-endian seq.
const HEADER_LEN: usize = 1 + 8;

/// What a subscriber listens to: one space of one tenant, optionally narrowed to a bucket (server spaces ordered per
/// bucket, and later presence and ephemeral channels, design §14.2).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Topic {
    /// The tenant; leads every channel name so tenants never share one.
    pub tenant: TenantId,
    /// The space.
    pub space: SpaceId,
    /// An optional sub-channel inside the space.
    pub bucket: Option<String>,
}

impl Topic {
    /// The topic for a whole space.
    pub const fn space(tenant: TenantId, space: SpaceId) -> Self {
        Self { tenant, space, bucket: None }
    }

    /// The topic for one account's own events (key events addressed to it, design §7.3): the bucket `account`
    /// of a pseudo-space whose id is the account id's bytes. Space ids and account ids are both random 16 bytes,
    /// and no space uses that bucket name, so it never meets a space's topic.
    pub fn account(tenant: TenantId, account: AccountId) -> Self {
        Self::bucket(tenant, SpaceId::from_bytes(*account.as_bytes()), "account")
    }

    /// The topic for one bucket of a space.
    pub fn bucket(tenant: TenantId, space: SpaceId, bucket: impl Into<String>) -> Self {
        Self { tenant, space, bucket: Some(bucket.into()) }
    }

    /// The channel name shared backends use: `ts:{tenant_hex}:{space_hex}` plus `:{bucket}` when there is one
    /// (ids as 32 lowercase hex digits).
    pub fn channel(&self) -> String {
        let mut s = String::with_capacity(3 + 32 + 1 + 32 + self.bucket.as_ref().map_or(0, |b| b.len() + 1));
        s.push_str("ts:");
        push_hex(&mut s, self.tenant.as_bytes());
        s.push(':');
        push_hex(&mut s, self.space.as_bytes());
        if let Some(b) = &self.bucket {
            s.push(':');
            s.push_str(b);
        }
        s
    }

    /// The topic named by a [`Topic::channel`] string, or `None` if it is not one.
    pub fn from_channel(name: &str) -> Option<Self> {
        let rest = name.strip_prefix("ts:")?;
        let mut parts = rest.splitn(3, ':');
        let tenant = TenantId::from_bytes(parse_hex16(parts.next()?)?);
        let space = SpaceId::from_bytes(parse_hex16(parts.next()?)?);
        let bucket = parts.next().map(str::to_owned);
        Some(Self { tenant, space, bucket })
    }
}

impl fmt::Display for Topic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.channel())
    }
}

fn push_hex(s: &mut String, bytes: &[u8; 16]) {
    for b in bytes {
        // Writing to a String cannot fail.
        let _ = write!(s, "{b:02x}");
    }
}

fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// One publication: "`topic` has reached `seq`", with the change itself when it is small.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BusEvent {
    /// Where it goes.
    pub topic: Topic,
    /// The space seq the event brings the topic to.
    pub seq: Seq,
    /// The encoded change when it is 1..=[`MAX_INLINE_PAYLOAD`] bytes; `None` makes the event a poke.
    pub payload: Option<Bytes>,
}

impl BusEvent {
    /// A poke: subscribers pull from storage up to `seq`.
    pub const fn poke(topic: Topic, seq: Seq) -> Self {
        Self { topic, seq, payload: None }
    }

    /// The event for a committed change: inline when `change` is at most [`MAX_INLINE_PAYLOAD`] bytes, else a poke.
    pub fn change(topic: Topic, seq: Seq, change: Bytes) -> Self {
        Self { topic, seq, payload: Some(change) }.bounded()
    }

    /// Whether this is a poke (no inline change).
    pub const fn is_poke(&self) -> bool {
        self.payload.is_none()
    }

    /// The event as it may travel: an empty or oversized payload becomes a poke.
    #[must_use]
    pub fn bounded(mut self) -> Self {
        if self.payload.as_ref().is_some_and(|p| p.is_empty() || p.len() > MAX_INLINE_PAYLOAD) {
            self.payload = None;
        }
        self
    }

    /// The binary frame shared backends carry (the topic travels as the channel name):
    /// `[FRAME_VERSION][seq: u64 big-endian][payload…]`. A frame of exactly 9 bytes is a poke.
    pub fn encode_frame(&self) -> Vec<u8> {
        let body = self.payload.as_deref().unwrap_or_default();
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.push(FRAME_VERSION);
        out.extend_from_slice(&self.seq.0.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    /// Decodes a frame made by [`BusEvent::encode_frame`] for `topic`.
    pub fn decode_frame(topic: Topic, frame: &[u8]) -> Result<Self, BusError> {
        let Some((&version, rest)) = frame.split_first() else {
            return Err(BusError::Malformed("empty frame".into()));
        };
        if version != FRAME_VERSION {
            return Err(BusError::Malformed(format!("unknown frame version {version}")));
        }
        let Some((seq, body)) = rest.split_first_chunk::<8>() else {
            return Err(BusError::Malformed("frame shorter than its header".into()));
        };
        if body.len() > MAX_INLINE_PAYLOAD {
            return Err(BusError::Malformed("inline payload over the limit".into()));
        }
        let payload = (!body.is_empty()).then(|| Bytes::copy_from_slice(body));
        Ok(Self { topic, seq: Seq(u64::from_be_bytes(*seq)), payload })
    }
}

/// What a [`Subscription`](crate::Subscription) yields.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Delivery {
    /// The next event on the topic.
    Event(BusEvent),
    /// Events on `topic` were dropped (a slow subscriber, or a reconnect to the backend): re-read from storage.
    Lagged {
        /// The topic that lost events.
        topic: Topic,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (TenantId, SpaceId) {
        (TenantId::from_bytes([0xab; 16]), SpaceId::from_bytes([0x01; 16]))
    }

    #[test]
    fn channel_names_round_trip() {
        let (t, s) = ids();
        let whole = Topic::space(t, s);
        assert_eq!(whole.channel(), format!("ts:{}:{}", "ab".repeat(16), "01".repeat(16)));
        assert_eq!(Topic::from_channel(&whole.channel()), Some(whole));
        let bucket = Topic::bucket(t, s, "post:42");
        assert!(bucket.channel().ends_with(":post:42"));
        assert_eq!(Topic::from_channel(&bucket.channel()), Some(bucket));
        assert_eq!(Topic::from_channel("ts:zz:01"), None);
        assert_eq!(Topic::from_channel("other"), None);
    }

    #[test]
    fn small_changes_inline_large_ones_poke() {
        let (t, s) = ids();
        let topic = Topic::space(t, s);
        let small = BusEvent::change(topic.clone(), Seq(3), Bytes::from(vec![7; MAX_INLINE_PAYLOAD]));
        assert!(!small.is_poke());
        let large = BusEvent::change(topic.clone(), Seq(3), Bytes::from(vec![7; MAX_INLINE_PAYLOAD + 1]));
        assert!(large.is_poke());
        assert!(BusEvent::change(topic, Seq(3), Bytes::new()).is_poke());
    }

    #[test]
    fn frames_round_trip() {
        let (t, s) = ids();
        let topic = Topic::space(t, s);
        for ev in [
            BusEvent::poke(topic.clone(), Seq(u64::MAX)),
            BusEvent::change(topic.clone(), Seq(9), Bytes::from_static(b"change")),
        ] {
            let frame = ev.encode_frame();
            assert_eq!(frame[0], FRAME_VERSION);
            assert_eq!(BusEvent::decode_frame(topic.clone(), &frame), Ok(ev));
        }
        assert_eq!(BusEvent::poke(topic.clone(), Seq(1)).encode_frame().len(), 9);
        assert!(BusEvent::decode_frame(topic.clone(), &[]).is_err());
        assert!(BusEvent::decode_frame(topic.clone(), &[2, 0, 0, 0, 0, 0, 0, 0, 1]).is_err());
        assert!(BusEvent::decode_frame(topic, &[1, 0, 0]).is_err());
    }
}
