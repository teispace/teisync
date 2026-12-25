//! A share link's live part (#173): its holders follow an ephemeral channel of the space (a rider's live
//! location) without an account, for as long as the link lasts.
//!
//! - **Sending.** A device keeps the links it seals for ([`LiveLinks`]): the ones it made with
//!   [`crate::ShareOptions::live`], and any another member's device made that the app hands it
//!   ([`crate::Client::add_live_share`]). Each message it sends on such a link's channel and space, on the
//!   connection or over HTTP, carries a copy sealed under the link's live key, which the server relays to the
//!   link's followers. With no live link nothing is sealed or sent. A link is dropped here at its expiry, when this
//!   device revokes it, and when this device lists the space's links and it is gone.
//! - **Following.** [`follow_share`] opens a link (one counted open), proves the open to the server, and streams
//!   the copies as [`LiveEvent`]s, as the browser reader does. Each copy is `{"v": 1, "at_ms", "value"}`: the
//!   value as JSON and when the device sent it, so a reader shows how old it is.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use teisync_crypto::share::{LIVE_OVERHEAD, LiveKey, ShareSecret};
use teisync_foundation::{AccountId, DeviceId, SpaceId, Value};

use crate::Error;
use crate::http::{hex, unhex};

/// The most live links one message carries copies for (the server relays no more).
const MAX_COPIES: usize = 8;

/// A share link this device seals live copies for ([`crate::Client::live_shares`]).
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct LiveShare {
    /// The link's id.
    pub id: [u8; 16],
    /// The space whose channel it follows.
    pub space: SpaceId,
    /// The channel.
    pub channel: String,
    /// When it lapses (Unix milliseconds); copies stop then.
    pub expires_ms: u64,
}

struct Live {
    share: LiveShare,
    key: LiveKey,
}

/// The live links this device seals for, loaded from the store and kept there.
#[derive(Default)]
pub(crate) struct LiveLinks(Mutex<Vec<Live>>);

impl std::fmt::Debug for LiveLinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveLinks")
            .field("links", &self.0.lock().unwrap_or_else(PoisonError::into_inner).len())
            .finish()
    }
}

/// `space (16) ‖ expires_ms (8, BE) ‖ secret (32) ‖ channel`.
fn record(share: &LiveShare, secret: &[u8; 32]) -> Vec<u8> {
    let mut r = Vec::with_capacity(56 + share.channel.len());
    r.extend_from_slice(share.space.as_bytes());
    r.extend_from_slice(&share.expires_ms.to_be_bytes());
    r.extend_from_slice(secret);
    r.extend_from_slice(share.channel.as_bytes());
    r
}

fn live(id: [u8; 16], r: &[u8]) -> Option<Live> {
    let space = SpaceId::from_bytes(r.get(..16)?.try_into().ok()?);
    let expires_ms = u64::from_be_bytes(r.get(16..24)?.try_into().ok()?);
    let secret: [u8; 32] = r.get(24..56)?.try_into().ok()?;
    let channel = String::from_utf8(r.get(56..)?.to_vec()).ok()?;
    let key = ShareSecret::from_bytes(secret).live_key().ok()?;
    (key.id() == id).then(|| Live { share: LiveShare { id, space, channel, expires_ms }, key })
}

impl LiveLinks {
    /// The links kept in `store`, for a client.
    pub(crate) fn open(store: &Mutex<teisync_store::Store>) -> Result<std::sync::Arc<Self>, Error> {
        Self::load(&store.lock().unwrap_or_else(PoisonError::into_inner)).map(std::sync::Arc::new)
    }

    /// The links kept in `store`.
    pub(crate) fn load(store: &teisync_store::Store) -> Result<Self, Error> {
        Ok(Self(Mutex::new(store.live_shares()?.into_iter().filter_map(|(id, r)| live(id, &r)).collect())))
    }

    /// Seals for `share` from now on (and keeps it in `store`).
    pub(crate) fn add(
        &self,
        store: &mut teisync_store::Store,
        share: LiveShare,
        secret: &ShareSecret,
    ) -> Result<(), Error> {
        let key = secret.live_key().map_err(|e| Error::Keys(e.into()))?;
        store.set_live_share(share.id, &record(&share, secret.expose()))?;
        let mut links = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        links.retain(|l| l.share.id != share.id);
        links.push(Live { share, key });
        Ok(())
    }

    /// Stops sealing for the links `gone` says, and forgets them in `store`; whether any was here.
    pub(crate) fn drop_where(
        &self,
        store: &mut teisync_store::Store,
        gone: impl Fn(&LiveShare) -> bool,
    ) -> Result<bool, Error> {
        let mut links = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut any = false;
        for l in links.iter().filter(|l| gone(&l.share)) {
            store.drop_live_share(l.share.id)?;
            any = true;
        }
        links.retain(|l| !gone(&l.share));
        Ok(any)
    }

    /// The links, without their secrets.
    pub(crate) fn list(&self) -> Vec<LiveShare> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).iter().map(|l| l.share.clone()).collect()
    }

    /// Whether any live link follows `channel` in `space` at `now_ms` (cheap: no sealing).
    pub(crate) fn any(&self, space: SpaceId, channel: &str, now_ms: u64) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|l| l.share.space == space && l.share.channel == channel && l.share.expires_ms > now_ms)
    }

    /// The copies of a message `device` sends on `channel` in `space` with `seq`, made at `at_ms`, one per live link
    /// that follows it at `now_ms`: `(link id, sealed copy)`. None for a value too large to copy on a channel that
    /// declares `max_bytes` (the message itself still goes).
    pub(crate) fn copies(
        &self,
        (space, channel, max_bytes): (SpaceId, &str, u32),
        (device, seq, at_ms, now_ms): (DeviceId, u64, u64, u64),
        value: &Value,
    ) -> Vec<([u8; 16], Vec<u8>)> {
        let links = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::new();
        let mut plain = None;
        for l in links.iter().filter(|l| l.share.space == space && l.share.channel == channel) {
            if l.share.expires_ms <= now_ms || out.len() >= MAX_COPIES {
                continue;
            }
            let plain = plain.get_or_insert_with(|| {
                serde_json::json!({ "v": 1, "at_ms": at_ms, "value": to_json(value) }).to_string().into_bytes()
            });
            if plain.len() + LIVE_OVERHEAD > teisync_crypto::share_proof::max_copy_bytes(max_bytes) {
                return Vec::new();
            }
            if let Ok(sealed) = l.key.seal(channel, device, seq, plain) {
                out.push((l.share.id, sealed));
            }
        }
        out
    }
}

/// A value as JSON for a live copy: bytes, ids and file references as hex.
pub(crate) fn to_json(v: &Value) -> serde_json::Value {
    use serde_json::Value as J;
    match v {
        Value::Null => J::Null,
        Value::Bool(b) => J::Bool(*b),
        Value::I64(i) => J::from(*i),
        Value::F64(f) => serde_json::Number::from_f64(*f).map_or(J::Null, J::Number),
        Value::Text(t) => J::String(t.clone()),
        Value::Bytes(b) | Value::Blob(teisync_foundation::BlobRefBytes(b)) => J::String(hex(b)),
        Value::Uuid(u) => J::String(hex(u)),
        Value::List(items) => J::Array(items.iter().map(to_json).collect()),
        Value::Map(m) => {
            J::Object(teisync_foundation::collect_map(m.iter().map(|(k, v)| (k.clone(), to_json(v))).collect()))
        }
    }
}

/// A share link's parts: the server's base URL, the tenant, the id and the secret.
pub(crate) struct Parsed {
    pub(crate) server: String,
    pub(crate) tenant: String,
    pub(crate) id: [u8; 16],
    pub(crate) secret: ShareSecret,
}

/// Parses `{server}/s/{tenant}/{id}#{secret}`, checking the id against the secret.
pub(crate) fn parse(link: &str) -> Result<Parsed, Error> {
    let bad = || Error::NotConfigured("a share link looks like https://…/s/<tenant>/<id>#<secret>");
    let (base, fragment) = link.split_once('#').ok_or_else(bad)?;
    let secret: [u8; 32] = URL_SAFE_NO_PAD.decode(fragment).ok().and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
    let secret = ShareSecret::from_bytes(secret);
    let (server, path) = base.rsplit_once("/s/").ok_or_else(bad)?;
    let (tenant, id) = path.split_once('/').ok_or_else(bad)?;
    let id = id.trim_end_matches('/');
    if unhex(id).as_deref() != Some(&secret.id()[..]) {
        return Err(Error::NotConfigured("this share link's id doesn't match its secret"));
    }
    Ok(Parsed { server: server.to_owned(), tenant: tenant.to_owned(), id: secret.id(), secret })
}

/// When a live link lapses, as its public status says. `NotFound` when it doesn't stand or has no live part.
pub(crate) async fn status(p: &Parsed) -> Result<u64, Error> {
    let http = crate::http::client()?;
    let url = format!("{}/v1/shares/{}/{}", p.server, p.tenant, hex(&p.id));
    let out = crate::http::json(http.get(url).send().await).await?;
    let live = out.get("live").and_then(serde_json::Value::as_bool);
    let expires_ms = out.get("expires_ms").and_then(serde_json::Value::as_u64);
    match (live, expires_ms) {
        (Some(true), Some(e)) => Ok(e),
        _ => Err(Error::Server {
            status: 404,
            message: "this share link has no live part".into(),
            kind: Some(crate::ErrorKind::NotFound),
            retry_after_ms: None,
        }),
    }
}

/// A message a link holder follows: another device's copy, opened.
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub struct LiveMessage {
    /// The sending device, as the server stamped it (bound in the copy's seal).
    pub device: DeviceId,
    /// The sending account, as the server stamped it.
    pub account: AccountId,
    /// The sender's order for its messages.
    pub seq: u64,
    /// When the sender sent it (its clock, Unix milliseconds), sealed with it.
    pub at_ms: u64,
    /// How long it stays current, in milliseconds.
    pub ttl_ms: u32,
    /// The value, as JSON (bytes and ids as hex).
    pub value: serde_json::Value,
}

/// What a link's live stream says next ([`LiveFollow::next`]).
#[derive(Clone, PartialEq, Debug)]
#[non_exhaustive]
pub enum LiveEvent {
    /// A message on the channel.
    Message(LiveMessage),
    /// The stream ended: `revoked`, `expired`, `gone` (lapsed, locked, or its maker is no longer an admin) or
    /// `restart` (the server is restarting: follow again).
    Ended(String),
}

/// A share link's live part, followed ([`follow_share`]).
pub struct LiveFollow {
    response: reqwest::Response,
    buf: Vec<u8>,
    key: LiveKey,
    channel: String,
    expires_ms: u64,
    last: HashMap<(AccountId, DeviceId), u64>,
}

impl std::fmt::Debug for LiveFollow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveFollow").field("channel", &self.channel).finish_non_exhaustive()
    }
}

impl LiveFollow {
    /// The channel followed.
    pub fn channel(&self) -> &str {
        &self.channel
    }

    /// When the link lapses (Unix milliseconds).
    pub fn expires_ms(&self) -> u64 {
        self.expires_ms
    }

    /// The next event; `None` once the stream closed. A copy that doesn't open, or isn't newer than the last kept
    /// from its device, is skipped.
    pub async fn next(&mut self) -> Result<Option<LiveEvent>, Error> {
        loop {
            while let Some(end) = self.buf.windows(2).position(|w| w == b"\n\n") {
                let raw: Vec<u8> = self.buf.drain(..end + 2).collect();
                let (event, data) = sse(&raw);
                match event.as_str() {
                    "end" => {
                        let why = serde_json::from_str::<serde_json::Value>(&data)
                            .ok()
                            .and_then(|v| v.get("reason")?.as_str().map(str::to_owned))
                            .unwrap_or_default();
                        return Ok(Some(LiveEvent::Ended(why)));
                    }
                    "message" => {
                        if let Some(m) = self.open(&data) {
                            return Ok(Some(LiveEvent::Message(m)));
                        }
                    }
                    _ => {}
                }
            }
            match self.response.chunk().await.map_err(|e| Error::Network(e.to_string()))? {
                Some(c) => self.buf.extend_from_slice(&c),
                None => return Ok(None),
            }
        }
    }

    fn open(&mut self, data: &str) -> Option<LiveMessage> {
        let v: serde_json::Value = serde_json::from_str(data).ok()?;
        let device = DeviceId::from_bytes(unhex(v.get("device")?.as_str()?)?.try_into().ok()?);
        let account = AccountId::from_bytes(unhex(v.get("account")?.as_str()?)?.try_into().ok()?);
        let seq: u64 = v.get("seq")?.as_str()?.parse().ok()?;
        let ttl_ms = u32::try_from(v.get("ttl_ms")?.as_u64()?).ok()?;
        let sealed = STANDARD.decode(v.get("payload")?.as_str()?).ok()?;
        let plain = self.key.open(&self.channel, device, seq, &sealed).ok()?;
        let copy: serde_json::Value = serde_json::from_slice(&plain).ok()?;
        if copy.get("v")?.as_u64()? != 1 {
            return None;
        }
        let last = self.last.entry((account, device)).or_default();
        if seq <= *last {
            return None;
        }
        *last = seq;
        let at_ms = copy.get("at_ms")?.as_u64()?;
        Some(LiveMessage { device, account, seq, at_ms, ttl_ms, value: copy.get("value")?.clone() })
    }
}

/// An event's name and data.
fn sse(raw: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(raw);
    let (mut event, mut data) = (String::new(), String::new());
    for line in text.lines() {
        if let Some(e) = line.strip_prefix("event:") {
            e.trim().clone_into(&mut event);
        } else if let Some(d) = line.strip_prefix("data:") {
            data.push_str(d.trim_start());
        }
    }
    (event, data)
}

/// Opens a share link that has a live part (one counted open, with its PIN when it has one) and follows the
/// channel, as the browser reader does. Needs no account. Fails as [`crate::read_share`] does, and with
/// `NotFound` when the link has no live part.
pub async fn follow_share(link: &str, pin: Option<&str>) -> Result<(crate::ShareContent, LiveFollow), Error> {
    let p = parse(link)?;
    let sealed = crate::share::open_sealed(&p, pin).await?;
    let (content, live) = crate::share::content(&p.secret.open(&sealed).map_err(|e| Error::Keys(e.into()))?)?;
    let channel = live.ok_or(Error::Server {
        status: 404,
        message: "this share link has no live part".into(),
        kind: Some(crate::ErrorKind::NotFound),
        retry_after_ms: None,
    })?;
    let proof = teisync_crypto::share_proof::live_proof(&p.id, &sealed);
    let http = crate::http::client()?;
    let url = format!("{}/v1/shares/{}/{}/live", p.server, p.tenant, hex(&p.id));
    let r = http
        .post(url)
        .body(serde_json::json!({ "proof": hex(&proof) }).to_string())
        .send()
        .await
        .map_err(|e| Error::Network(e.to_string()))?;
    if !r.status().is_success() {
        return Err(crate::http::json(Ok(r)).await.err().unwrap_or(Error::Network("unexpected answer".into())));
    }
    let mut follow = LiveFollow {
        response: r,
        buf: Vec::new(),
        key: p.secret.live_key().map_err(|e| Error::Keys(e.into()))?,
        channel,
        expires_ms: 0,
        last: HashMap::new(),
    };
    // The first event names the channel and expiry.
    loop {
        if let Some(end) = follow.buf.windows(2).position(|w| w == b"\n\n") {
            let raw: Vec<u8> = follow.buf.drain(..end + 2).collect();
            let (event, data) = sse(&raw);
            if event == "live" {
                let v: serde_json::Value = serde_json::from_str(&data).unwrap_or_default();
                follow.expires_ms = v.get("expires_ms").and_then(serde_json::Value::as_u64).unwrap_or(0);
                return Ok((content, follow));
            }
            continue;
        }
        match follow.response.chunk().await.map_err(|e| Error::Network(e.to_string()))? {
            Some(c) => follow.buf.extend_from_slice(&c),
            None => return Err(Error::Network("the live stream closed at once".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn copies_go_to_the_links_of_the_channel_and_open_for_their_holder() {
        let store = &mut teisync_store::Store::open_in_memory(
            std::sync::Arc::new(teisync_schema::Schema::from_toml("version = 1").unwrap()),
            std::sync::Arc::new(teisync_foundation::SystemClock),
        )
        .unwrap();
        let links = LiveLinks::default();
        let (space, other) = (SpaceId::new_v7(1), SpaceId::new_v7(2));
        let secret = ShareSecret::generate().unwrap();
        let share = LiveShare { id: secret.id(), space, channel: "location".into(), expires_ms: 10_000 };
        links.add(store, share.clone(), &secret).unwrap();
        let me = DeviceId::new_random();
        let value = Value::Map([("lat".to_owned(), Value::F64(27.7))].into());
        assert!(links.copies((space, "typing", 64), (me, 1, 5_000, 5_000), &value).is_empty(), "another channel");
        assert!(links.copies((other, "location", 64), (me, 1, 5_000, 5_000), &value).is_empty(), "another space");
        assert!(links.copies((space, "location", 64), (me, 1, 9_000, 10_000), &value).is_empty(), "lapsed");
        // A message made earlier (sent over HTTP from the background) carries the time it was made.
        let copies = links.copies((space, "location", 64), (me, 7, 4_000, 5_000), &value);
        assert_eq!(copies.len(), 1);
        let plain = secret.live_key().unwrap().open("location", me, 7, &copies[0].1).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(v, serde_json::json!({ "v": 1, "at_ms": 4_000, "value": { "lat": 27.7 } }));
        let big = Value::Text("x".repeat(300));
        assert!(links.copies((space, "location", 64), (me, 8, 5_000, 5_000), &big).is_empty(), "too large to copy");
        assert_eq!(links.copies((space, "location", 512), (me, 8, 5_000, 5_000), &big).len(), 1, "a larger channel");

        // Kept in the store, and dropped from it.
        let again = LiveLinks::load(store).unwrap();
        assert_eq!(again.list(), vec![share.clone()]);
        assert!(again.drop_where(store, |l| l.id == share.id).unwrap());
        assert_eq!(LiveLinks::load(store).unwrap().list(), vec![]);
        assert!(!format!("{links:?}").contains(&hex(secret.expose())));
    }

    #[test]
    fn a_link_parses_only_with_its_own_secret() {
        let s = ShareSecret::generate().unwrap();
        let url = format!(
            "https://x.example/app/s/{}/{}#{}",
            teisync_foundation::TenantId::new_random(),
            hex(&s.id()),
            URL_SAFE_NO_PAD.encode(s.expose())
        );
        let p = parse(&url).unwrap();
        assert_eq!((p.server.as_str(), p.id), ("https://x.example/app", s.id()));
        let other = URL_SAFE_NO_PAD.encode(ShareSecret::generate().unwrap().expose());
        assert!(parse(&format!("{}#{other}", url.split_once('#').unwrap().0)).is_err());
        assert!(parse("https://x.example/nothing").is_err());
        assert_eq!(
            sse(b"event: end\ndata: {\"reason\":\"revoked\"}\n\n"),
            ("end".into(), "{\"reason\":\"revoked\"}".into())
        );
    }
}
