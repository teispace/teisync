//! Push notifications on the device (#180, design §14.2 B6): where this device's notifications go, notifying a
//! space's members at once, and opening a push when it arrives.
//!
//! - [`crate::Client::set_push_target`], [`crate::Client::remove_push_target`] and [`crate::Client::push_targets`]
//!   register, update, remove and list this device's push targets (`/v1/push/targets/{id}`).
//! - [`crate::Client::notify`] sends a [`Notice`] to members of a space now (`POST /v1/spaces/{space}/notify`); in
//!   a private space its payload is sealed here first, as [`crate::Client::schedule_notify`] seals.
//! - [`crate::Client::open_push`] opens a push that arrived (the APNs `userInfo`, the FCM `data`, or a Web Push
//!   body, as JSON) with this device's keys. A notification extension, which runs apart from the app and its
//!   database, opens it with [`open_push`] and a [`NoticeBundle`] the app exported for it
//!   ([`crate::Client::notice_bundle`]) instead.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value as Json, json};
use teisync_client::KeysError;
use teisync_crypto::keys::SignPublic;
use teisync_crypto::notice::{NoticeKey, SealPurpose, notice_header, open_notice_with};
use teisync_foundation::{AccountId, DeviceId, SpaceId, Value};
use zeroize::Zeroizing;

use crate::Error;
use crate::http::json as answer;
use crate::scheduled::{Api, NotifyClass};

/// The most bytes of a push target's id.
pub const MAX_PUSH_TARGET_ID: usize = 64;
/// The most epochs a [`NoticeBundle`] keeps per space.
pub const MAX_BUNDLE_EPOCHS: usize = 16;
/// The most spaces a [`NoticeBundle`] holds.
pub const MAX_BUNDLE_SPACES: usize = 1024;

/// The push service a target is reached through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PushPlatform {
    /// Apple Push Notification service, production.
    Apns,
    /// APNs' sandbox, for development builds.
    ApnsSandbox,
    /// Firebase Cloud Messaging.
    Fcm,
    /// Web Push (RFC 8030): browsers, and UnifiedPush distributors.
    WebPush,
}

impl PushPlatform {
    /// The server's name for it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apns => "apns",
            Self::ApnsSandbox => "apns_sandbox",
            Self::Fcm => "fcm",
            Self::WebPush => "webpush",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "apns" => Self::Apns,
            "apns_sandbox" => Self::ApnsSandbox,
            "fcm" => Self::Fcm,
            "webpush" => Self::WebPush,
            _ => return None,
        })
    }
}

/// What a target shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PushKind {
    /// The app's notifications.
    #[default]
    Device,
    /// A Live Activity's updates (APNs only): its push token, and the disclosed fields as its content state.
    LiveActivity,
}

impl PushKind {
    /// The server's name for it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::LiveActivity => "live_activity",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "device" => Self::Device,
            "live_activity" => Self::LiveActivity,
            _ => return None,
        })
    }
}

/// Where this device's notifications reach it. Printed without its token.
#[derive(Clone, PartialEq, Eq)]
pub struct PushTarget {
    /// The push service.
    pub platform: PushPlatform,
    /// The APNs device token (hex), the FCM registration token, or the Web Push subscription as JSON
    /// (`{"endpoint", "keys": {"p256dh", "auth"}}`, as the browser's `PushSubscription.toJSON()` gives it).
    pub token: String,
    /// The APNs topic: the app's bundle id (with `.push-type.liveactivity` for a Live Activity). APNs only.
    pub topic: Option<String>,
    /// What it shows.
    pub kind: PushKind,
}

impl PushTarget {
    /// A target for the app's notifications.
    pub fn new(platform: PushPlatform, token: impl Into<String>) -> Self {
        Self { platform, token: token.into(), topic: None, kind: PushKind::Device }
    }

    /// The same target with an APNs topic.
    #[must_use]
    pub fn topic(mut self, topic: impl Into<String>) -> Self {
        self.topic = Some(topic.into());
        self
    }

    /// The same target for `kind`.
    #[must_use]
    pub const fn kind(mut self, kind: PushKind) -> Self {
        self.kind = kind;
        self
    }
}

impl std::fmt::Debug for PushTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushTarget")
            .field("platform", &self.platform)
            .field("topic", &self.topic)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// One of this device's push targets, as [`crate::Client::push_targets`] lists it (the server never returns a
/// token).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushTargetInfo {
    /// Its id on this device.
    pub id: String,
    /// The push service.
    pub platform: PushPlatform,
    /// The APNs topic, if any.
    pub topic: Option<String>,
    /// What it shows.
    pub kind: PushKind,
    /// When it was last set (Unix milliseconds, the server's clock).
    pub updated_ms: u64,
}

/// A notification the server took ([`crate::Client::notify`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notified {
    /// The notification's id: every push of it carries it.
    pub id: String,
    /// How many accounts it goes to (0: nobody to notify; nothing was queued).
    pub recipients: u32,
}

/// Checks a target's id as the server does, and refuses the two that can't be a path segment.
pub(crate) fn check_id(id: &str) -> Result<(), Error> {
    let ok = !id.is_empty()
        && id.len() <= MAX_PUSH_TARGET_ID
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && id != "."
        && id != "..";
    if ok { Ok(()) } else { Err(bad("a push target's id is 1 to 64 letters, digits, '-', '_' or '.'")) }
}

fn bad(why: &'static str) -> Error {
    Error::NotConfigured(why)
}

fn no_answer(what: &'static str) -> Error {
    Error::Server { status: 502, message: format!("the server sent no {what}"), kind: None, retry_after_ms: None }
}

/// The body of `PUT /v1/push/targets/{id}`.
pub(crate) fn target_body(device: DeviceId, t: &PushTarget) -> Json {
    let mut body = json!({ "device": device.to_string(), "platform": t.platform.as_str(), "token": t.token,
        "kind": t.kind.as_str() });
    if let Some(topic) = &t.topic {
        body["topic"] = json!(topic);
    }
    body
}

impl Api {
    fn target_url(&self, id: &str) -> String {
        format!("{}/v1/push/targets/{id}", self.url)
    }

    pub(crate) async fn set_target(&self, device: DeviceId, id: &str, t: &PushTarget) -> Result<(), Error> {
        check_id(id)?;
        let req = self.http.put(self.target_url(id)).bearer_auth(&self.token).json(&target_body(device, t));
        answer(req.send().await).await.map(|_| ())
    }

    pub(crate) async fn remove_target(&self, device: DeviceId, id: &str) -> Result<bool, Error> {
        check_id(id)?;
        let req = self.http.delete(format!("{}?device={device}", self.target_url(id)));
        match answer(req.bearer_auth(&self.token).send().await).await {
            Ok(_) => Ok(true),
            Err(Error::Server { status: 404, kind, .. }) if kind.is_none_or(|k| k == crate::ErrorKind::NotFound) => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    pub(crate) async fn targets(&self, device: DeviceId) -> Result<Vec<PushTargetInfo>, Error> {
        let url = format!("{}/v1/push/targets?device={device}", self.url);
        let req = self.http.get(url).bearer_auth(&self.token);
        let out = answer(req.send().await).await?;
        let list = out.get("targets").and_then(Json::as_array).ok_or_else(|| no_answer("list"))?;
        Ok(list
            .iter()
            .filter_map(|t| {
                Some(PushTargetInfo {
                    id: t.get("id")?.as_str()?.to_owned(),
                    platform: PushPlatform::parse(t.get("platform")?.as_str()?)?,
                    topic: t.get("topic").and_then(Json::as_str).map(str::to_owned),
                    kind: PushKind::parse(t.get("kind")?.as_str()?)?,
                    updated_ms: t.get("updated_ms")?.as_u64()?,
                })
            })
            .collect())
    }

    pub(crate) async fn notify(&self, space: SpaceId, body: &Json) -> Result<Notified, Error> {
        let url = format!("{}/v1/spaces/{space}/notify", self.url);
        let out = answer(self.http.post(url).bearer_auth(&self.token).json(body).send().await).await?;
        let id = out.get("id").and_then(Json::as_str).ok_or_else(|| no_answer("notification id"))?.to_owned();
        let recipients = out.get("recipients").and_then(Json::as_u64).ok_or_else(|| no_answer("recipient count"))?;
        Ok(Notified { id, recipients: u32::try_from(recipients).unwrap_or(u32::MAX) })
    }
}

/// What a notification extension needs to open pushes for some spaces, and nothing else of them: for each space,
/// the notice keys of its newest epochs ([`NoticeKey`]) and the account identities whose notices it accepts, or
/// that the space isn't private (its pushes carry the payload as given). [`crate::Client::notice_bundle`] makes
/// one; [`open_push`] opens with it.
///
/// It is a snapshot: export it again whenever the device synced (a new epoch, a member added or removed), and
/// delete it when the account signs out. Until then a notice under a newer epoch fails with
/// [`crate::ErrorKind::NotFound`], and a member removed since still counts as one for the epochs it held. Keep the
/// bytes only where the app and its extensions read them (a shared keychain group). Printed without its keys.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NoticeBundle {
    spaces: Vec<BundledSpace>,
}

#[derive(Clone, PartialEq, Eq)]
struct BundledSpace {
    space: SpaceId,
    private: bool,
    keys: Vec<NoticeKey>,
    senders: Vec<SignPublic>,
}

const BUNDLE_MAGIC: &[u8; 4] = b"TSNB";
const BUNDLE_VERSION: u8 = 1;

impl NoticeBundle {
    /// Adds a private space: its notice keys (newest first) and the identities that may send to it.
    pub(crate) fn add_private(&mut self, space: SpaceId, keys: Vec<NoticeKey>, senders: Vec<SignPublic>) {
        self.spaces.push(BundledSpace { space, private: true, keys, senders });
    }

    /// Adds a space whose pushes carry their payload as given.
    pub(crate) fn add_plain(&mut self, space: SpaceId) {
        self.spaces.push(BundledSpace { space, private: false, keys: Vec::new(), senders: Vec::new() });
    }

    /// The spaces it covers.
    pub fn spaces(&self) -> Vec<SpaceId> {
        self.spaces.iter().map(|s| s.space).collect()
    }

    fn get(&self, space: SpaceId) -> Option<&BundledSpace> {
        self.spaces.iter().find(|s| s.space == space)
    }

    /// The bundle as bytes, zeroised on drop:
    /// `"TSNB" ‖ version 1 ‖ spaces (2) ‖ per space: space (16) ‖ private (1) ‖ keys (1) ‖ NoticeKey::to_bytes
    /// (52) per key ‖ senders (2) ‖ identity (32) per sender`, counts big-endian.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(7 + self.spaces.len() * 64));
        out.extend_from_slice(BUNDLE_MAGIC);
        out.push(BUNDLE_VERSION);
        out.extend_from_slice(&u16::try_from(self.spaces.len()).unwrap_or(u16::MAX).to_be_bytes());
        for s in self.spaces.iter().take(usize::from(u16::MAX)) {
            out.extend_from_slice(s.space.as_bytes());
            out.push(u8::from(s.private));
            out.push(u8::try_from(s.keys.len()).unwrap_or(u8::MAX));
            for k in s.keys.iter().take(usize::from(u8::MAX)) {
                out.extend_from_slice(k.to_bytes().as_slice());
            }
            out.extend_from_slice(&u16::try_from(s.senders.len()).unwrap_or(u16::MAX).to_be_bytes());
            for who in s.senders.iter().take(usize::from(u16::MAX)) {
                out.extend_from_slice(&who.0);
            }
        }
        out
    }

    /// Reads [`NoticeBundle::to_bytes`].
    ///
    /// # Errors
    /// [`crate::ErrorKind::Invalid`] when the bytes aren't a bundle this version reads.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let malformed = || bad("not a notice bundle");
        let mut r = Reader(b);
        if r.take(4).ok_or_else(malformed)? != BUNDLE_MAGIC || r.u8().ok_or_else(malformed)? != BUNDLE_VERSION {
            return Err(malformed());
        }
        let n = r.u16().ok_or_else(malformed)?;
        let mut spaces = Vec::with_capacity(usize::from(n).min(MAX_BUNDLE_SPACES));
        for _ in 0..n {
            let space = SpaceId::from_bytes(r.array::<16>().ok_or_else(malformed)?);
            let private = match r.u8().ok_or_else(malformed)? {
                0 => false,
                1 => true,
                _ => return Err(malformed()),
            };
            let nkeys = r.u8().ok_or_else(malformed)?;
            let mut keys = Vec::with_capacity(usize::from(nkeys));
            for _ in 0..nkeys {
                let k =
                    NoticeKey::from_bytes(r.take(NoticeKey::LEN).ok_or_else(malformed)?).map_err(|_| malformed())?;
                if k.space != space {
                    return Err(malformed());
                }
                keys.push(k);
            }
            let nsenders = r.u16().ok_or_else(malformed)?;
            let mut senders = Vec::with_capacity(usize::from(nsenders).min(1024));
            for _ in 0..nsenders {
                senders.push(SignPublic(r.array::<32>().ok_or_else(malformed)?));
            }
            spaces.push(BundledSpace { space, private, keys, senders });
        }
        if !r.0.is_empty() {
            return Err(malformed());
        }
        Ok(Self { spaces })
    }
}

impl std::fmt::Debug for NoticeBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let spaces: Vec<_> = self
            .spaces
            .iter()
            .map(|s| (s.space, s.private, s.keys.iter().map(|k| k.epoch).collect::<Vec<_>>(), s.senders.len()))
            .collect();
        f.debug_struct("NoticeBundle").field("spaces", &spaces).finish()
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.array::<2>()?))
    }
}

/// A push, opened ([`open_push`], [`crate::Client::open_push`]). Printed without its payload or disclosed values.
#[derive(Clone, PartialEq)]
pub struct PushNotice {
    /// The push's id: the same on every retry of it, so a receiver can drop duplicates.
    pub id: String,
    /// The notification's id (shared by all its pushes).
    pub notice: String,
    /// The space it is about.
    pub space: SpaceId,
    /// The sending account, as the server says; `None` for the app's backend. In a private space trust
    /// [`PushNotice::sender`] instead: it is proven by the seal.
    pub from: Option<AccountId>,
    /// How urgent.
    pub class: NotifyClass,
    /// The collapse key, if any.
    pub collapse_key: Option<String>,
    /// When it was asked for (Unix milliseconds, the server's clock).
    pub created_ms: u64,
    /// The account identity that sealed it: a member of the space. `None` when nothing was sealed (a readable or
    /// server space, or no payload).
    pub sender: Option<SignPublic>,
    /// The key epoch it was sealed under, when sealed.
    pub epoch: Option<u32>,
    /// What the sender sent: opened in a private space, as given in any other; empty for none.
    pub payload: Vec<u8>,
    /// The plaintext fields the push carried, when its platform puts them in the app's data (FCM, Web Push, the
    /// relay; on APNs they are in `aps`).
    pub disclosed: BTreeMap<String, Value>,
}

impl std::fmt::Debug for PushNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushNotice")
            .field("id", &self.id)
            .field("space", &self.space)
            .field("class", &self.class)
            .field("epoch", &self.epoch)
            .field("payload_bytes", &self.payload.len())
            .field("disclosed", &self.disclosed.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// A push's fields before its payload is opened.
pub(crate) struct Arrived {
    pub(crate) notice: PushNotice,
    pub(crate) sealed: Vec<u8>,
}

/// An object, or a string holding one as JSON (FCM's data values are strings).
fn object(v: &Json) -> Option<Map<String, Json>> {
    match v {
        Json::Object(o) => Some(o.clone()),
        Json::String(s) => match serde_json::from_str(s).ok()? {
            Json::Object(o) => Some(o),
            _ => None,
        },
        _ => None,
    }
}

fn class(s: &str) -> Option<NotifyClass> {
    Some(match s {
        "critical" => NotifyClass::Critical,
        "time_sensitive" => NotifyClass::TimeSensitive,
        "normal" => NotifyClass::Normal,
        "background" => NotifyClass::Background,
        _ => return None,
    })
}

fn disclosed(o: Option<Map<String, Json>>) -> BTreeMap<String, Value> {
    teisync_foundation::collect_map(
        o.into_iter()
            .flatten()
            .filter_map(|(k, v)| {
                let v = match v {
                    Json::Bool(b) => Value::Bool(b),
                    Json::String(s) => Value::Text(s),
                    Json::Number(n) => n.as_i64().map(Value::I64).or_else(|| n.as_f64().map(Value::F64))?,
                    _ => return None,
                };
                Some((k, v))
            })
            .collect(),
    )
}

/// Reads a push as JSON: the APNs `userInfo` or FCM `data` (the fields under `teisync`), a Web Push or relay body,
/// or the `teisync` object itself.
pub(crate) fn parse(push: &[u8]) -> Result<Arrived, Error> {
    let not_ours = || bad("not a teisync push");
    let top: Json = serde_json::from_slice(push).map_err(|_| bad("a push is JSON"))?;
    let top = top.as_object().ok_or_else(not_ours)?;
    let fields = match top.get("teisync") {
        Some(inner) => object(inner).ok_or_else(not_ours)?,
        None => top.clone(),
    };
    let text = |k: &str| fields.get(k).and_then(Json::as_str);
    let space = text("space").and_then(|s| s.parse().ok()).ok_or_else(not_ours)?;
    let sealed = STANDARD.decode(text("sealed").unwrap_or_default()).map_err(|_| not_ours())?;
    let shown = top.get("disclosed").or_else(|| fields.get("disclosed")).and_then(object);
    let notice = PushNotice {
        id: text("id").ok_or_else(not_ours)?.to_owned(),
        notice: text("notice").ok_or_else(not_ours)?.to_owned(),
        space,
        from: text("from").and_then(|a| a.parse().ok()),
        class: text("class").and_then(class).ok_or_else(not_ours)?,
        collapse_key: text("collapse_key").map(str::to_owned),
        created_ms: fields.get("created_ms").and_then(Json::as_u64).unwrap_or_default(),
        sender: None,
        epoch: None,
        payload: Vec::new(),
        disclosed: disclosed(shown),
    };
    Ok(Arrived { notice, sealed })
}

/// Opens a push with a [`NoticeBundle`], without a client: for a notification extension (iOS) or any process that
/// doesn't open the app's database. `push` is the push as JSON: the APNs `userInfo`, the FCM `data` map, or a Web
/// Push body. `purpose` and `context` must be the sender's, as for [`crate::Client::open_sealed`]. Local: no
/// network, no database.
///
/// # Errors
/// [`crate::ErrorKind::Invalid`] when `push` isn't a teisync push; [`crate::ErrorKind::NotFound`] when the bundle
/// doesn't cover the space or holds no key for the epoch it names (export the bundle again);
/// [`crate::ErrorKind::Forbidden`] when the sender isn't one the bundle accepts; [`crate::ErrorKind::Corrupt`] when
/// it doesn't open (another purpose, context or space, or changed on the way).
pub fn open_push(
    bundle: &NoticeBundle,
    push: &[u8],
    purpose: &SealPurpose<'_>,
    context: &[u8],
) -> Result<PushNotice, Error> {
    let Arrived { mut notice, sealed } = parse(push)?;
    let space = bundle.get(notice.space).ok_or(Error::Keys(KeysError::NoKey))?;
    if !space.private || sealed.is_empty() {
        notice.payload = sealed;
        return Ok(notice);
    }
    let header = notice_header(&sealed).map_err(KeysError::from)?;
    let key = space.keys.iter().find(|k| k.epoch == header.epoch).ok_or(Error::Keys(KeysError::NoKey))?;
    let sender = *space.senders.iter().find(|s| s.kid() == header.sender).ok_or(Error::Keys(KeysError::NotMember))?;
    notice.payload = open_notice_with(key, &sender, purpose, context, &sealed).map_err(KeysError::from)?;
    notice.sender = Some(sender);
    notice.epoch = Some(header.epoch);
    Ok(notice)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use teisync_crypto::keys::{AccountKeys, EpochKey, Secret};
    use teisync_crypto::notice::seal_notice;

    use super::*;
    use crate::ErrorKind;

    const ALERT: SealPurpose<'static> = SealPurpose::new("myapp/v1/alert");

    fn space() -> SpaceId {
        SpaceId::from_bytes([7; 16])
    }

    fn push(space: SpaceId, sealed: &[u8]) -> Json {
        json!({ "id": "n1:d:t", "notice": "n1", "space": space.to_string(), "from": AccountId::from_bytes([3; 16])
            .to_string(), "account": AccountId::from_bytes([4; 16]).to_string(), "device": "d", "class": "critical",
            "collapse_key": "sos", "sealed": STANDARD.encode(sealed), "created_ms": 42 })
    }

    #[test]
    fn target_ids_are_checked_as_the_server_checks_them() {
        for ok in ["app", "la.1", "web_2-x", &"x".repeat(64)] {
            assert!(check_id(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "a b", "é", &"x".repeat(65)] {
            assert_eq!(check_id(bad).unwrap_err().kind(), ErrorKind::Invalid, "{bad:?}");
        }
    }

    #[test]
    fn the_target_body_names_this_device() {
        let device = DeviceId::from_bytes([5; 16]);
        let apns = PushTarget::new(PushPlatform::ApnsSandbox, "a1b2").topic("app.example").kind(PushKind::LiveActivity);
        assert_eq!(
            target_body(device, &apns),
            json!({ "device": device.to_string(), "platform": "apns_sandbox", "token": "a1b2", "topic": "app.example",
                "kind": "live_activity" })
        );
        let fcm = target_body(device, &PushTarget::new(PushPlatform::Fcm, "tok"));
        assert_eq!((fcm["platform"].as_str(), fcm.get("topic")), (Some("fcm"), None));
        let shown = format!("{apns:?}");
        assert!(!shown.contains("a1b2"), "{shown}");
    }

    #[test]
    fn a_bundle_round_trips_and_refuses_anything_else() {
        let alice = AccountKeys::generate().unwrap();
        let k0 = EpochKey::from_bytes(space(), 0, Secret::from_bytes([1; 32])).notice_key();
        let k1 = EpochKey::from_bytes(space(), 1, Secret::from_bytes([2; 32])).notice_key();
        let mut b = NoticeBundle::default();
        b.add_private(space(), vec![k1, k0], vec![alice.identity_public()]);
        b.add_plain(SpaceId::from_bytes([8; 16]));
        let bytes = b.to_bytes();
        assert_eq!(NoticeBundle::from_bytes(&bytes).unwrap(), b);
        assert_eq!(b.spaces(), [space(), SpaceId::from_bytes([8; 16])]);
        assert_eq!(NoticeBundle::from_bytes(&NoticeBundle::default().to_bytes()).unwrap(), NoticeBundle::default());
        for cut in 0..bytes.len() {
            assert!(NoticeBundle::from_bytes(&bytes[..cut]).is_err(), "cut at {cut}");
        }
        assert!(NoticeBundle::from_bytes(&[bytes.as_slice(), b"x"].concat()).is_err(), "trailing");
        let mut other = bytes.to_vec();
        other[4] = 2;
        assert!(NoticeBundle::from_bytes(&other).is_err(), "version");
        let shown = format!("{b:?}");
        assert!(!shown.contains("[1, 1, 1"), "{shown}");
    }

    #[test]
    fn a_push_opens_with_a_bundle_in_any_platform_shape() {
        let alice = AccountKeys::generate().unwrap();
        let epoch = EpochKey::from_bytes(space(), 3, Secret::from_bytes([9; 32]));
        let sealed = seal_notice(&epoch, &alice, &ALERT, b"sos", b"27.7,85.3").unwrap();
        let mut bundle = NoticeBundle::default();
        bundle.add_private(space(), vec![epoch.notice_key()], vec![alice.identity_public()]);
        let inner = push(space(), &sealed);
        let apns = json!({ "aps": { "alert": { "body": "New alert" } }, "teisync": inner });
        let fcm =
            json!({ "teisync": inner.to_string(), "disclosed": json!({ "title": "Family", "n": 2 }).to_string() });
        for (shape, p) in [("apns", &apns), ("fcm", &fcm), ("inner", &inner)] {
            let n = open_push(&bundle, p.to_string().as_bytes(), &ALERT, b"sos").unwrap();
            assert_eq!(n.payload, b"27.7,85.3", "{shape}");
            assert_eq!((n.sender, n.epoch), (Some(alice.identity_public()), Some(3)), "{shape}");
            assert_eq!((n.id.as_str(), n.notice.as_str(), n.class), ("n1:d:t", "n1", NotifyClass::Critical));
            assert_eq!((n.collapse_key.as_deref(), n.created_ms), (Some("sos"), 42));
            assert_eq!(n.from, Some(AccountId::from_bytes([3; 16])));
        }
        let n = open_push(&bundle, fcm.to_string().as_bytes(), &ALERT, b"sos").unwrap();
        assert_eq!(n.disclosed, [("n".into(), Value::I64(2)), ("title".into(), Value::from("Family"))].into());
        assert!(!format!("{n:?}").contains("27.7"));

        let code = |b: &NoticeBundle, p: &Json, ctx: &[u8]| open_push(b, p.to_string().as_bytes(), &ALERT, ctx);
        assert_eq!(code(&bundle, &inner, b"other").unwrap_err().kind(), ErrorKind::Corrupt, "context");
        assert_eq!(code(&NoticeBundle::default(), &inner, b"sos").unwrap_err().kind(), ErrorKind::NotFound);
        let mut stale = NoticeBundle::default();
        let old = EpochKey::from_bytes(space(), 2, Secret::from_bytes([9; 32]));
        stale.add_private(space(), vec![old.notice_key()], vec![alice.identity_public()]);
        assert_eq!(code(&stale, &inner, b"sos").unwrap_err().kind(), ErrorKind::NotFound, "epoch");
        let mut strangers = NoticeBundle::default();
        strangers.add_private(
            space(),
            vec![epoch.notice_key()],
            vec![AccountKeys::generate().unwrap().identity_public()],
        );
        assert_eq!(code(&strangers, &inner, b"sos").unwrap_err().kind(), ErrorKind::Forbidden, "sender");
        for not_push in
            [json!([1]), json!({ "aps": {} }), json!({ "teisync": "x" }), json!({ "teisync": { "space": 1 } })]
        {
            assert_eq!(code(&bundle, &not_push, b"sos").unwrap_err().kind(), ErrorKind::Invalid, "{not_push}");
        }
        assert_eq!(open_push(&bundle, b"not json", &ALERT, b"").unwrap_err().kind(), ErrorKind::Invalid);
    }

    #[test]
    fn a_plain_space_and_an_empty_payload_need_no_key() {
        let mut bundle = NoticeBundle::default();
        bundle.add_plain(space());
        let n = open_push(&bundle, push(space(), b"as given").to_string().as_bytes(), &ALERT, b"").unwrap();
        assert_eq!((n.payload.as_slice(), n.sender), (b"as given".as_slice(), None));
        let mut private = NoticeBundle::default();
        private.add_private(space(), vec![], vec![]);
        let mut wake = push(space(), b"");
        wake["class"] = json!("background");
        let n = open_push(&private, wake.to_string().as_bytes(), &ALERT, b"").unwrap();
        assert_eq!((n.payload.len(), n.class), (0, NotifyClass::Background));
    }
}
