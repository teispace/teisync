//! Share links (#173): a read-only snapshot that anyone holding the link opens in a browser, without an account.
//!
//! [`crate::Client::create_share`] seals what the app chooses to share ([`ShareContent`]: a summary of records it
//! read, a photo, papers) under a new random secret. It posts the sealed body to the server and returns a URL that
//! carries the secret in its fragment. Browsers never send the fragment, so the server, which stores the body and
//! counts opens, can't read it. An admin of the space lists ([`crate::Client::shares`]) and revokes
//! ([`crate::Client::revoke_share`]) the space's links. [`read_share`] opens a link from Rust, as the browser
//! reader does.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::json;
use teisync_crypto::share::ShareSecret;
use teisync_foundation::{SpaceId, TenantId};

use crate::Error;
use crate::http::{hex, json, unhex};

/// What a link shows: the app's bytes with their media type and a title. Printed without the title or bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareContent {
    /// The media type of `body` (`application/json`, `text/plain`, `image/jpeg`, …).
    pub content_type: String,
    /// A short title the reader shows above it.
    pub title: String,
    /// The bytes.
    pub body: Vec<u8>,
}

/// How long a link lasts, how often it opens, and its PIN. Printed without the PIN.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareOptions {
    /// How long the link lasts: a minute to 30 days.
    pub ttl: Duration,
    /// The most opens (`None`: no cap).
    pub max_opens: Option<u32>,
    /// A PIN the reader must type (4 to 64 characters), given to them apart from the link.
    pub pin: Option<String>,
    /// An ephemeral channel of the space the link's holders also follow, live, while it lasts (a rider's
    /// location): this device then seals a copy of each message it sends there for them ([`crate::share_live`]).
    pub live: Option<String>,
    /// Files the link shows too (a photo, papers): each is copied for the link, sealed under its own key, and
    /// uploaded with it (at most 100 copies, variants included). Needs [`crate::Config::files`].
    pub files: Vec<ShareFile>,
}

/// A file a link shows ([`ShareOptions::files`]). The device copies it for the link, sealed under a key only the
/// link's URL gives, and uploads the copy, which the space holds for the link alone (it counts for the account's
/// and the space's file quotas) until the link lapses or is revoked. The file's own key never leaves the device.
/// Printed without the file.
#[derive(Clone, PartialEq, Eq)]
pub struct ShareFile {
    /// The file: a `blob` field's value (its encoded reference).
    pub file: teisync_foundation::BlobRefBytes,
    /// The blob field it is held in (`collection.field`): its upload policy checks the copy (else the loosest).
    pub field: Option<String>,
    /// The name the reader offers it under; `None` keeps the file's own name.
    pub name: Option<String>,
    /// Variants of the file to copy too when it has them (`thumb`): the reader shows the first one that is an
    /// image in its place until the file itself is asked for.
    pub variants: Vec<String>,
}

impl std::fmt::Debug for ShareFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareFile")
            .field("field", &self.field)
            .field("variants", &self.variants)
            .finish_non_exhaustive()
    }
}

/// A link just made.
#[derive(Clone, PartialEq, Eq)]
pub struct CreatedShare {
    /// The link to hand out. It carries the secret: anyone holding it reads the snapshot (within its limits).
    pub url: String,
    /// The link's id, to revoke it.
    pub id: [u8; 16],
    /// When it lapses (Unix milliseconds).
    pub expires_ms: i64,
}

impl std::fmt::Debug for ShareContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareContent")
            .field("content_type", &self.content_type)
            .field("bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ShareOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareOptions")
            .field("ttl", &self.ttl)
            .field("max_opens", &self.max_opens)
            .field("pin", &self.pin.is_some())
            .field("live", &self.live)
            .field("files", &self.files.len())
            .finish()
    }
}

impl std::fmt::Debug for CreatedShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedShare")
            .field("id", &hex(&self.id))
            .field("expires_ms", &self.expires_ms)
            .finish_non_exhaustive()
    }
}

/// One of a space's live links, as its admins see it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ShareLinkInfo {
    /// Its id.
    pub id: [u8; 16],
    /// When it was made (Unix milliseconds).
    pub created_ms: i64,
    /// When it lapses (Unix milliseconds).
    pub expires_ms: i64,
    /// The most opens (`None`: no cap).
    pub max_opens: Option<u32>,
    /// How many times it was opened.
    pub opens: u32,
    /// Whether it needs a PIN.
    pub pin: bool,
    /// Whether wrong PINs locked it.
    pub locked: bool,
}

/// The shortest and longest a link lasts.
const TTL: std::ops::RangeInclusive<Duration> = Duration::from_secs(60)..=Duration::from_secs(30 * 24 * 3600);

fn invalid(why: &'static str) -> Error {
    Error::NotConfigured(why)
}

/// The link's payload. `files` is the list of its file copies (`[{"blob", "type", "name", "size", "variants"}]`),
/// which readers that predate files ignore.
fn payload(content: &ShareContent, created_ms: u64, live: Option<&str>, files: &[serde_json::Value]) -> Vec<u8> {
    let mut p = json!({
        "v": 1,
        "type": content.content_type,
        "title": content.title,
        "created_ms": created_ms,
        "body": STANDARD.encode(&content.body),
    });
    if let Some(channel) = live {
        p["live"] = json!({ "channel": channel });
    }
    if !files.is_empty() {
        p["files"] = files.into();
    }
    p.to_string().into_bytes()
}

/// The content of an opened payload, and the channel its holders follow when the link has a live part.
pub(crate) fn content(plain: &[u8]) -> Result<(ShareContent, Option<String>), Error> {
    let bad =
        || Error::Keys(teisync_client::KeysError::Crypto(teisync_crypto::CryptoError::Malformed("share payload")));
    let v: serde_json::Value = serde_json::from_slice(plain).map_err(|_| bad())?;
    if v.get("v").and_then(serde_json::Value::as_u64) != Some(1) {
        return Err(bad());
    }
    let text = |k: &str| v.get(k).and_then(|s| s.as_str()).map(str::to_owned);
    let live = v.get("live").and_then(|l| l.get("channel")?.as_str()).map(str::to_owned);
    let content = ShareContent {
        content_type: text("type").ok_or_else(bad)?,
        title: text("title").unwrap_or_default(),
        body: text("body").and_then(|b| STANDARD.decode(b).ok()).ok_or_else(bad)?,
    };
    Ok((content, live))
}

/// Checks `options` before anything is made.
pub(crate) fn check(options: &ShareOptions) -> Result<(), Error> {
    if !TTL.contains(&options.ttl) {
        return Err(invalid("a share link lasts from a minute to 30 days"));
    }
    if options.max_opens == Some(0) {
        return Err(invalid("max_opens is at least 1 (None for no cap)"));
    }
    if options.pin.as_ref().is_some_and(|p| !(4..=64).contains(&p.chars().count())) {
        return Err(invalid("a share link's PIN has 4 to 64 characters"));
    }
    Ok(())
}

/// Makes a link under `secret` (new and random): seals `content` and the list of its file copies (made already,
/// uploaded once the link exists), posts it for `space`, and returns the URL with the secret in its fragment.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn create(
    http: &reqwest::Client,
    url: &str,
    token: &str,
    space: SpaceId,
    content: &ShareContent,
    options: &ShareOptions,
    now_ms: u64,
    secret: &ShareSecret,
    files: &[serde_json::Value],
) -> Result<CreatedShare, Error> {
    check(options)?;
    let id = secret.id();
    let sealed =
        secret.seal(&payload(content, now_ms, options.live.as_deref(), files)).map_err(|e| Error::Keys(e.into()))?;
    let mut body = json!({
        "id": hex(&id),
        "body": STANDARD.encode(&sealed),
        "ttl_ms": u64::try_from(options.ttl.as_millis()).unwrap_or(u64::MAX),
    });
    if let Some(max) = options.max_opens {
        body["max_opens"] = json!(max);
    }
    if let Some(pin) = &options.pin {
        body["pin_check"] = json!(hex(&secret.pin_check(pin)));
    }
    if let Some(channel) = &options.live {
        body["live"] = json!(channel);
    }
    let out =
        json(http.post(format!("{url}/v1/spaces/{space}/shares")).bearer_auth(token).json(&body).send().await).await?;
    // A server that stored the link but doesn't name its tenant (older than this SDK) leaves a link nobody can
    // open: take it back rather than leave it holding one of the space's places.
    let tenant = out.get("tenant").and_then(|t| t.as_str()).and_then(|t| t.parse::<TenantId>().ok());
    let expires_ms = out.get("expires_ms").and_then(serde_json::Value::as_i64);
    let (Some(tenant), Some(expires_ms)) = (tenant, expires_ms) else {
        let _ = revoke(http, url, token, space, id).await;
        return Err(Error::Server {
            status: 502,
            message: "the server doesn't name a share link's tenant; update it".into(),
            kind: Some(crate::ErrorKind::Unsupported),
            retry_after_ms: None,
        });
    };
    let link = format!("{url}/s/{tenant}/{}#{}", hex(&id), URL_SAFE_NO_PAD.encode(secret.expose()));
    Ok(CreatedShare { url: link, id, expires_ms })
}

/// A space's live links (admins only).
pub(crate) async fn list(
    http: &reqwest::Client,
    url: &str,
    token: &str,
    space: SpaceId,
) -> Result<Vec<ShareLinkInfo>, Error> {
    let out = json(http.get(format!("{url}/v1/spaces/{space}/shares")).bearer_auth(token).send().await).await?;
    let list = out.get("shares").and_then(|d| d.as_array()).cloned().unwrap_or_default();
    Ok(list
        .iter()
        .filter_map(|l| {
            Some(ShareLinkInfo {
                id: unhex(l.get("id")?.as_str()?)?.try_into().ok()?,
                created_ms: l.get("created_ms")?.as_i64()?,
                expires_ms: l.get("expires_ms")?.as_i64()?,
                max_opens: l.get("max_opens").and_then(serde_json::Value::as_u64).and_then(|n| u32::try_from(n).ok()),
                opens: u32::try_from(l.get("opens")?.as_u64()?).ok()?,
                pin: l.get("pin")?.as_bool()?,
                locked: l.get("locked")?.as_bool()?,
            })
        })
        .collect())
}

/// Revokes a link (admins only); the next open fails.
pub(crate) async fn revoke(
    http: &reqwest::Client,
    url: &str,
    token: &str,
    space: SpaceId,
    id: [u8; 16],
) -> Result<(), Error> {
    json(http.delete(format!("{url}/v1/spaces/{space}/shares/{}", hex(&id))).bearer_auth(token).send().await)
        .await
        .map(drop)
}

/// Opens a share link from its URL, with its PIN when it has one, and counts one open, as the browser reader does.
/// Needs no account. `NotFound` when it can't be opened (lapsed, spent, revoked or locked), `Unauthorized` when
/// it needs a PIN, `Forbidden` for a wrong one (counted).
pub async fn read_share(link: &str, pin: Option<&str>) -> Result<ShareContent, Error> {
    let p = crate::share_live::parse(link)?;
    let sealed = open_sealed(&p, pin).await?;
    let plain = p.secret.open(&sealed).map_err(|e| Error::Keys(e.into()))?;
    content(&plain).map(|(c, _)| c)
}

/// One counted open of a parsed link: its sealed body.
pub(crate) async fn open_sealed(p: &crate::share_live::Parsed, pin: Option<&str>) -> Result<Vec<u8>, Error> {
    let body = match pin {
        Some(pin) => json!({ "pin_check": hex(&p.secret.pin_check(pin)) }).to_string(),
        None => String::new(),
    };
    let http = crate::http::client()?;
    let r = http
        .post(format!("{}/v1/shares/{}/{}/open", p.server, p.tenant, hex(&p.id)))
        .body(body)
        .send()
        .await
        .map_err(|e| Error::Network(e.to_string()))?;
    if !r.status().is_success() {
        return Err(json(Ok(r)).await.err().unwrap_or(Error::Network("unexpected answer".into())));
    }
    Ok(r.bytes().await.map_err(|e| Error::Network(e.to_string()))?.to_vec())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_payload_round_trips() {
        let c = ShareContent { content_type: "image/jpeg".into(), title: "Crash".into(), body: vec![0, 255, 7] };
        assert_eq!(content(&payload(&c, 5, None, &[])).unwrap(), (c.clone(), None));
        assert_eq!(content(&payload(&c, 5, Some("location"), &[])).unwrap(), (c.clone(), Some("location".into())));
        let files = [json!({ "blob": "00", "type": "image/jpeg", "size": 3 })];
        let p: serde_json::Value = serde_json::from_slice(&payload(&c, 5, None, &files)).unwrap();
        assert_eq!(p["files"][0]["size"], 3, "the list of copies travels in the sealed payload");
        assert_eq!(content(&payload(&c, 5, None, &files)).unwrap(), (c, None), "older readers ignore it");
        assert!(content(b"{\"v\":2}").is_err());
        assert!(content(b"not json").is_err());
    }
}
