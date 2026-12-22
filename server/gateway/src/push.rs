//! Push targets over HTTP (design §14.2 B6), with the same bearer token as sync: where notifications reach each of
//! the account's devices.
//!
//! - `PUT /v1/push/targets/{id}` `{"device"?, "platform", "token", "topic"?, "kind"?}`: registers or replaces one
//!   target of a device (204). `platform` is `apns`, `apns_sandbox`, `fcm` or `webpush`; `token` is the APNs device
//!   token (hex), the FCM registration token, or the Web Push subscription as JSON (`{"endpoint", "keys": {"p256dh",
//!   "auth"}}`); `topic` is the APNs topic (the app's bundle id), needed for APNs only; `kind` is `device` (default)
//!   or `live_activity` (APNs only). `id` names the target on its device (1 to 64 letters, digits, `-`, `_`, `.`).
//!   A device holds at most [`MAX_PER_DEVICE`] targets (409 past it).
//! - `DELETE /v1/push/targets/{id}?device=`: removes it (204, or 404 when it wasn't there).
//! - `GET /v1/push/targets?device=`: the device's targets, without their tokens: `{"targets": [{"id", "platform",
//!   "topic", "kind", "updated_ms"}]}`.
//!
//! - `POST /v1/spaces/{space}/notify` `{"to": "members" | ["<account>", …], "class", "collapse_key"?, "sealed":
//!   "<hex>", "disclosed"?}`: pushes a notification to members of the space (202 `{"id", "recipients"}`); see
//!   [`teisync_server_core::notify`]. The caller must be an active member, and so must each recipient; `members`
//!   is every active member but the caller. `class` is `critical`, `time_sensitive`, `normal` or `background`.
//!   Limited per account (`limits.notify`). 501 when the server sends no notifications.
//!
//! The device is the token's own when it is bound to one; otherwise the request names it (`device` in the body or
//! the query), and it must be an active device of the account. Removing the device or erasing the account removes
//! its targets. Tokens are never logged or returned.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use serde::Deserialize;
use teisync_auth::{Authenticator, Principal};
use teisync_bus::Bus;
use teisync_foundation::DeviceId;
use teisync_foundation::{AccountId, ErrorKind, SpaceId};
use teisync_server_core::{CoreError, Limited, NotifyClass, NotifyRequest, Recipients, Who};
use teisync_storage::{PushTarget, SyncStore};
use teisync_telemetry::metrics;

use crate::Gateway;
use crate::rest::{fail, fail_kind, limited, principal, unhex_vec};

/// The most targets one device holds.
pub const MAX_PER_DEVICE: u32 = 8;
/// The most bytes of a token (a Web Push subscription is the longest).
const MAX_TOKEN: usize = 4096;
/// The most bytes of an APNs topic.
const MAX_TOPIC: usize = 256;
/// The most bytes of a target id.
const MAX_ID: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetIn {
    #[serde(default)]
    device: Option<String>,
    platform: String,
    token: String,
    #[serde(default)]
    topic: Option<String>,
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceQuery {
    #[serde(default)]
    device: Option<String>,
}

/// A notification request's body, as members and the admin API send it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyIn {
    /// `"members"`, or a list of account ids.
    pub to: ToIn,
    /// How urgent.
    pub class: NotifyClass,
    /// Replaces earlier notifications with the same key on the device.
    #[serde(default)]
    pub collapse_key: Option<String>,
    /// The sealed payload, hex (empty for a background notification).
    #[serde(default)]
    pub sealed: String,
    /// Plaintext fields the push shows as they are.
    #[serde(default)]
    pub disclosed: Option<serde_json::Map<String, serde_json::Value>>,
}

/// Who a notification goes to, as JSON.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ToIn {
    /// `"members"`.
    Word(String),
    /// Account ids.
    List(Vec<String>),
}

impl NotifyIn {
    /// The request for `space`, or why it is malformed.
    pub fn request(self, space: SpaceId) -> Result<NotifyRequest, &'static str> {
        let to = match self.to {
            ToIn::Word(w) if w == "members" => Recipients::Members,
            ToIn::Word(_) => return Err("to is \"members\" or a list of account ids"),
            ToIn::List(l) => Recipients::Accounts(
                l.iter()
                    .map(|a| a.parse::<AccountId>())
                    .collect::<Result<_, _>>()
                    .map_err(|_| "a recipient is not an account id")?,
            ),
        };
        let sealed = unhex_vec(&self.sealed).ok_or("sealed must be hex")?;
        Ok(NotifyRequest {
            space,
            to,
            class: self.class,
            collapse_key: self.collapse_key,
            sealed,
            disclosed: self.disclosed,
        })
    }
}

/// The HTTP answer to a refused notification.
pub fn notify_refusal(e: &CoreError) -> Response {
    match e {
        CoreError::Refused(kind, why) => {
            let status = match kind {
                ErrorKind::NotFound => StatusCode::NOT_FOUND,
                ErrorKind::Forbidden => StatusCode::FORBIDDEN,
                ErrorKind::Unsupported => StatusCode::NOT_IMPLEMENTED,
                _ => StatusCode::BAD_REQUEST,
            };
            fail_kind(status, *kind, why)
        }
        e => fail_kind(StatusCode::SERVICE_UNAVAILABLE, e.kind(), "try again later"),
    }
}

/// The routes, on the gateway's state, with the scheduled notifications' (`/v1/scheduled`, see `scheduled.rs`).
pub fn push_router<S: SyncStore, A: Authenticator, B: Bus>(gw: Arc<Gateway<S, A, B>>) -> axum::Router {
    axum::Router::new()
        .route("/v1/spaces/{space}/notify", axum::routing::post(notify::<S, A, B>))
        .route("/v1/push/targets", get(list::<S, A, B>))
        .route("/v1/push/targets/{id}", put(put_target::<S, A, B>).delete(delete_target::<S, A, B>))
        .with_state(gw.clone())
        .merge(crate::scheduled::routes(gw))
}

/// Checks a target: its id, platform, token shape, topic and kind.
fn check(id: &str, body: &TargetIn) -> Result<(), &'static str> {
    let id_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= MAX_ID
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !id_ok(id) {
        return Err("the target id is 1 to 64 letters, digits, '-', '_' or '.'");
    }
    if body.token.is_empty() || body.token.len() > MAX_TOKEN {
        return Err("the token is 1 to 4096 bytes");
    }
    let apns = matches!(body.platform.as_str(), "apns" | "apns_sandbox");
    match body.platform.as_str() {
        "apns" | "apns_sandbox" => {
            if body.token.len() > 200 || !body.token.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("an APNs token is hex");
            }
            if body.topic.as_deref().is_none_or(|t| t.is_empty() || t.len() > MAX_TOPIC) {
                return Err("APNs needs a topic (the app's bundle id) of 1 to 256 bytes");
            }
        }
        "fcm" => {
            if body.token.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
                return Err("an FCM token has no spaces or control characters");
            }
        }
        "webpush" => {
            let sub: serde_json::Value = serde_json::from_str(&body.token).map_err(|_| "a Web Push token is JSON")?;
            // The keys as browsers give them: base64url, padded or not (some send the standard alphabet).
            let key_len = |v: &serde_json::Value| {
                use base64::Engine as _;
                let s = v.as_str()?.trim_end_matches('=').replace('+', "-").replace('/', "_");
                base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).ok().map(|k| (k.len(), k.first().copied()))
            };
            let endpoint = sub["endpoint"].as_str().unwrap_or_default();
            let p256dh_ok = key_len(&sub["keys"]["p256dh"]) == Some((65, Some(4)));
            let auth_ok = key_len(&sub["keys"]["auth"]).is_some_and(|(n, _)| n == 16);
            if !endpoint.starts_with("https://") || !p256dh_ok || !auth_ok {
                return Err("a Web Push token is a subscription: an https endpoint, keys p256dh (a P-256 point) and \
                            auth (16 bytes), base64url");
            }
        }
        _ => return Err("platform is apns, apns_sandbox, fcm or webpush"),
    }
    if !apns && body.topic.is_some() {
        return Err("only APNs takes a topic");
    }
    match body.kind.as_deref() {
        None | Some("device") => Ok(()),
        Some("live_activity") if apns => Ok(()),
        Some("live_activity") => Err("Live Activities are APNs only"),
        Some(_) => Err("kind is device or live_activity"),
    }
}

/// The device a request is about: the token's own, or the one it names, which must be an active device of the
/// account.
async fn device_of<S: SyncStore>(store: &S, p: &Principal, named: Option<&str>) -> Result<DeviceId, Response> {
    let named = match named {
        Some(d) => Some(d.parse::<DeviceId>().map_err(|_| fail(StatusCode::BAD_REQUEST, "device is not a valid id"))?),
        None => None,
    };
    let device = match (p.device, named) {
        (Some(own), Some(other)) if own != other => {
            return Err(fail(StatusCode::FORBIDDEN, "this token is for another device"));
        }
        (Some(d), _) | (None, Some(d)) => d,
        (None, None) => return Err(fail(StatusCode::BAD_REQUEST, "name the device")),
    };
    match store.device(p.tenant, p.account, device).await {
        Ok(Some(d)) if d.revoked_ms.is_none() => Ok(device),
        Ok(_) => Err(fail(StatusCode::NOT_FOUND, "register this device first")),
        Err(e) => Err(fail_kind(StatusCode::SERVICE_UNAVAILABLE, e.kind(), "storage unavailable")),
    }
}

async fn put_target<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<TargetIn>,
) -> Response {
    let store = &**gw.server.store();
    let p = match principal(&*gw.auth, store, &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if let Err(why) = check(&id, &body) {
        return fail(StatusCode::BAD_REQUEST, why);
    }
    let device = match device_of(store, &p, body.device.as_deref()).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let target = PushTarget {
        device,
        id,
        platform: body.platform,
        token: body.token,
        topic: body.topic,
        kind: body.kind.unwrap_or_else(|| "device".to_owned()),
        updated_ms: i64::try_from(gw.clock.now_ms()).unwrap_or(i64::MAX),
    };
    match store.push_target_put(p.tenant, p.account, &target, MAX_PER_DEVICE).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => fail(StatusCode::CONFLICT, "this device has 8 push targets; remove one first"),
        Err(e) => fail_kind(StatusCode::SERVICE_UNAVAILABLE, e.kind(), "storage unavailable"),
    }
}

async fn notify<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(space): Path<String>,
    headers: HeaderMap,
    Json(body): Json<NotifyIn>,
) -> Response {
    let p = match principal(&*gw.auth, &**gw.server.store(), &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let Ok(space) = space.parse::<SpaceId>() else { return fail(StatusCode::BAD_REQUEST, "space is not a valid id") };
    let req = match body.request(space) {
        Ok(r) => r,
        Err(why) => return fail(StatusCode::BAD_REQUEST, why),
    };
    if let Err(r) =
        gw.server.limiter().check(Limited::Notify, None, &Who::signed_in(p.tenant, p.account, p.device)).await
    {
        return limited(&r);
    }
    let class = req.class.as_str();
    match gw.server.notify(p.tenant, Some(p.account), req).await {
        Ok((id, n)) => {
            if n > 0 {
                metrics().notify_queued("member", class);
            }
            (StatusCode::ACCEPTED, Json(serde_json::json!({ "id": id, "recipients": n }))).into_response()
        }
        Err(e) => notify_refusal(&e),
    }
}

async fn delete_target<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Path(id): Path<String>,
    Query(q): Query<DeviceQuery>,
    headers: HeaderMap,
) -> Response {
    let store = &**gw.server.store();
    let p = match principal(&*gw.auth, store, &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let device = match device_of(store, &p, q.device.as_deref()).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match store.push_target_delete(p.tenant, p.account, device, &id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => fail(StatusCode::NOT_FOUND, "no such push target"),
        Err(e) => fail_kind(StatusCode::SERVICE_UNAVAILABLE, e.kind(), "storage unavailable"),
    }
}

async fn list<S: SyncStore, A: Authenticator, B: Bus>(
    State(gw): State<Arc<Gateway<S, A, B>>>,
    Query(q): Query<DeviceQuery>,
    headers: HeaderMap,
) -> Response {
    let store = &**gw.server.store();
    let p = match principal(&*gw.auth, store, &*gw.clock, gw.server.limiter(), &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let device = match device_of(store, &p, q.device.as_deref()).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    match store.push_targets(p.tenant, p.account).await {
        Ok(all) => {
            let targets: Vec<_> = all
                .iter()
                .filter(|t| t.device == device)
                .map(|t| {
                    serde_json::json!({ "id": t.id, "platform": t.platform, "topic": t.topic, "kind": t.kind,
                        "updated_ms": t.updated_ms })
                })
                .collect();
            Json(serde_json::json!({ "targets": targets })).into_response()
        }
        Err(e) => fail_kind(StatusCode::SERVICE_UNAVAILABLE, e.kind(), "storage unavailable"),
    }
}

/// The OpenAPI description of these routes (`crate::openapi`).
#[derive(utoipa::OpenApi)]
#[openapi(paths())]
pub(crate) struct Doc;

#[cfg(test)]
mod tests {
    use super::*;

    fn body(platform: &str, token: &str, topic: Option<&str>, kind: Option<&str>) -> TargetIn {
        TargetIn {
            device: None,
            platform: platform.into(),
            token: token.into(),
            topic: topic.map(Into::into),
            kind: kind.map(Into::into),
        }
    }

    #[test]
    fn targets_are_checked_per_platform() {
        let apns = "a1b2".repeat(16);
        let point = format!("BA{}", "A".repeat(85));
        let sub = format!(
            r#"{{"endpoint":"https://push.example/x","keys":{{"p256dh":"{point}","auth":"AAAAAAAAAAAAAAAAAAAAAA"}}}}"#
        );
        let sub = sub.as_str();
        assert_eq!(check("app", &body("apns", &apns, Some("app.example"), None)), Ok(()));
        assert_eq!(check("la.1", &body("apns_sandbox", &apns, Some("app.example"), Some("live_activity"))), Ok(()));
        assert_eq!(check("app", &body("fcm", "fcm:token_1-x", None, None)), Ok(()));
        assert_eq!(check("web", &body("webpush", sub, None, None)), Ok(()));

        assert!(check("", &body("fcm", "t", None, None)).is_err(), "empty id");
        assert!(check("has space", &body("fcm", "t", None, None)).is_err());
        assert!(check(&"x".repeat(65), &body("fcm", "t", None, None)).is_err());
        assert!(check("app", &body("apns", "not hex", Some("app.example"), None)).is_err());
        assert!(check("app", &body("apns", &apns, None, None)).is_err(), "APNs needs a topic");
        assert!(check("app", &body("fcm", "t", Some("app.example"), None)).is_err(), "only APNs takes a topic");
        assert!(check("app", &body("fcm", "t", None, Some("live_activity"))).is_err());
        assert!(check("app", &body("fcm", "a b", None, None)).is_err());
        assert!(check("app", &body("fcm", &"t".repeat(4097), None, None)).is_err());
        assert!(check("app", &body("webpush", r#"{"endpoint":"http://x","keys":{}}"#, None, None)).is_err());
        let short = r#"{"endpoint":"https://push.example/x","keys":{"p256dh":"BNc","auth":"tBH"}}"#;
        assert!(check("app", &body("webpush", short, None, None)).is_err(), "keys too short");
        assert!(check("app", &body("webpush", &sub.replace("BA", "CA"), None, None)).is_err(), "not a point");
        assert!(check("app", &body("sms", "t", None, None)).is_err());
        assert!(check("app", &body("fcm", "t", None, Some("watch"))).is_err());
    }
}
