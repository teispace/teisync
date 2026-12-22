//! Web Push (RFC 8030): pushes to browsers and UnifiedPush distributors. Each message is encrypted for its
//! subscription (RFC 8291, `aes128gcm`, RFC 8188) and the request is signed with the server's VAPID key (RFC 8292),
//! so the push service learns neither what it carries nor anything but which server sent it.
//!
//! The message is the same JSON the other senders give the app: the notification under `teisync` (its payload still
//! sealed) and the disclosed fields under `disclosed`; the service worker opens it with the SDK's `open_push`. Its
//! urgency follows the class (critical and time-sensitive are `high`, background `low`), its `Topic` is the collapse
//! key (hashed when it isn't a short base64url word), and it lives a day.
//!
//! Crypto is aws-lc-rs, the workspace's one provider: P-256 ECDH with a fresh key per message, HKDF-SHA-256,
//! AES-128-GCM, and ES256 for the VAPID token.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, ECDH_P256, UnparsedPublicKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use teisync_server_core::NotifyClass;

use super::{Outcome, Push, Pusher, TenantId, by_status, retry_after, transport};
use crate::BoxError;
use crate::config::WebPushConfig;

/// The record size the header announces: the whole message is one record.
const RECORD_SIZE: u32 = 4096;
/// Header bytes: salt 16, record size 4, key id length 1, the server's public key 65.
const HEADER: usize = 16 + 4 + 1 + 65;
/// The most plaintext one record carries: the record size less the header, the delimiter and the tag.
pub(crate) const MAX_MESSAGE: usize = RECORD_SIZE as usize - HEADER - 1 - 16;
/// How long a VAPID token is valid (RFC 8292 allows at most a day).
const TOKEN_TTL: Duration = Duration::from_secs(12 * 3600);
/// How long a token is reused before a new one is signed.
const TOKEN_REUSE: Duration = Duration::from_secs(3600);
/// How long a push service keeps a message for a device that is offline.
const TTL_SECS: u64 = 86_400;

pub(crate) struct WebPush {
    subject: String,
    key: EcdsaKeyPair,
    /// The VAPID public key, base64url: the `k` of every request, and the app's `applicationServerKey`.
    public: String,
    client: reqwest::Client,
    /// Signed tokens by push service origin.
    tokens: Mutex<HashMap<String, (String, Instant)>>,
    /// Whether endpoints on this machine or a private network, and plain `http`, are allowed.
    allow_private: bool,
}

impl WebPush {
    pub(crate) fn new(c: &WebPushConfig, timeout: Duration) -> Result<Self, BoxError> {
        let der = pem_der(&c.key()?).ok_or("notify.webpush: the key is not PEM")?;
        let key = EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_FIXED_SIGNING, &der)
            .map_err(|_| "notify.webpush: the key is not a P-256 private key (PKCS#8 or SEC1 PEM)")?;
        let public = URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
        Ok(Self {
            subject: c.subject.clone(),
            key,
            public,
            client: web_client(timeout, c.allow_private_endpoints)?,
            tokens: Mutex::new(HashMap::new()),
            allow_private: c.allow_private_endpoints,
        })
    }

    /// The VAPID public key (base64url, uncompressed point): what browsers subscribe with.
    pub(crate) fn public_key(&self) -> &str {
        &self.public
    }

    /// A VAPID token for the push service at `origin`, signed again after an hour.
    fn token(&self, origin: &str) -> Result<String, String> {
        let mut cached = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((t, at)) = cached.get(origin)
            && at.elapsed() < TOKEN_REUSE
        {
            return Ok(t.clone());
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let t = vapid_token(&self.key, origin, &self.subject, now + TOKEN_TTL.as_secs())?;
        if cached.len() >= 1024 {
            cached.clear();
        }
        cached.insert(origin.to_owned(), (t.clone(), Instant::now()));
        Ok(t)
    }
}

/// The HTTP client for push services: no redirects, and only public addresses unless `allow_private`.
fn web_client(timeout: Duration, allow_private: bool) -> Result<reqwest::Client, BoxError> {
    let b = reqwest::Client::builder()
        .user_agent(teisync_auth::USER_AGENT)
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(5)))
        .redirect(reqwest::redirect::Policy::none());
    Ok(if allow_private { b } else { b.dns_resolver(PublicOnly) }.build()?)
}

/// The DER inside a PEM block.
fn pem_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("-----")).collect();
    if body.is_empty() || !pem.contains("-----BEGIN") {
        return None;
    }
    STANDARD.decode(body).ok()
}

/// A VAPID JWT (RFC 8292 §2): ES256 over `{aud, exp, sub}`.
pub(crate) fn vapid_token(key: &EcdsaKeyPair, aud: &str, sub: &str, exp: u64) -> Result<String, String> {
    let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = URL_SAFE_NO_PAD.encode(json!({ "aud": aud, "exp": exp, "sub": sub }).to_string());
    let signed = format!("{header}.{claims}");
    let sig = key.sign(&SystemRandom::new(), signed.as_bytes()).map_err(|_| "couldn't sign the VAPID token")?;
    Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref())))
}

/// Whether an address is on the public internet: not this machine, a private or shared network, a reserved or
/// multicast range, nor an IPv6 form that carries such an IPv4 address (mapped, compatible, NAT64, 6to4).
pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            match s[0] {
                0 if s[1..5] == [0; 4] && (s[5] == 0 || s[5] == 0xffff) => public_v4(embedded(s[6], s[7])),
                0x64 if s[1] == 0xff9b && s[2..6] == [0; 4] => public_v4(embedded(s[6], s[7])),
                0x64 if s[1] == 0xff9b && s[2] == 1 => false,
                0x2002 => public_v4(embedded(s[1], s[2])),
                0x2001 if s[1] == 0 || s[1] == 0xdb8 => false,
                first => (first & 0xfe00) != 0xfc00 && (first & 0xffc0) != 0xfe80 && (first & 0xffc0) != 0xfec0,
            }
        }
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 0 && c == 0))
}

/// Whether the worker may post to `url`: `https` to a public host, unless `allow_private` (tests, closed networks).
/// A device picks the endpoint, so this keeps the worker off the server's own machine and network. An address is
/// checked here; a host name here by its name and again by every address it resolves to ([`PublicOnly`]).
pub(crate) fn may_post(url: &reqwest::Url, allow_private: bool) -> bool {
    if allow_private {
        return matches!(url.scheme(), "https" | "http");
    }
    let host = url.host_str().unwrap_or_default();
    let public = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().map_or_else(
        |_| {
            let d = host.trim_end_matches('.').to_ascii_lowercase();
            !(d.is_empty() || d == "localhost" || d.ends_with(".localhost"))
        },
        is_public,
    );
    url.scheme() == "https" && public
}

/// Resolves push service hosts to their public addresses only, so a name that points at this machine or a private
/// network (or comes to, between two lookups) is never connected to.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.filter(|a| is_public(a.ip())).collect();
            if addrs.is_empty() {
                return Err("the push service has no public address".into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// A subscription's address and keys.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Subscription {
    pub endpoint: String,
    /// The origin of the endpoint: the token's audience.
    pub origin: String,
    pub p256dh: [u8; 65],
    pub auth: [u8; 16],
}

/// Reads a subscription as browsers give it (`PushSubscription.toJSON()`).
pub(crate) fn subscription(token: &str) -> Option<Subscription> {
    let v: Value = serde_json::from_str(token).ok()?;
    let endpoint = v["endpoint"].as_str()?.to_owned();
    let url = reqwest::Url::parse(&endpoint).ok()?;
    if !matches!(url.scheme(), "https" | "http") {
        return None;
    }
    let origin = url.origin().ascii_serialization();
    // Browsers give base64url without padding; tolerate padding and the standard alphabet.
    let key = |k: &str| -> Option<Vec<u8>> {
        let s = v["keys"][k].as_str()?.trim_end_matches('=').replace('+', "-").replace('/', "_");
        URL_SAFE_NO_PAD.decode(s).ok()
    };
    let p256dh: [u8; 65] = key("p256dh")?.try_into().ok()?;
    let auth: [u8; 16] = key("auth")?.try_into().ok()?;
    (p256dh[0] == 4).then_some(Subscription { endpoint, origin, p256dh, auth })
}

/// HKDF output of `n` bytes.
struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf(salt: &[u8], ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), String> {
    Salt::new(HKDF_SHA256, salt)
        .extract(ikm)
        .expand(info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| "key derivation failed".to_owned())
}

/// Encrypts `message` for a subscription (RFC 8291 §3, RFC 8188), one record, with the server's ephemeral key
/// `server` and `salt`: `salt ‖ record size ‖ 65 ‖ server public key ‖ AES-128-GCM(message ‖ 0x02)`.
pub(crate) fn encrypt(
    p256dh: &[u8; 65],
    auth: &[u8; 16],
    message: &[u8],
    server: &agreement::PrivateKey,
    salt: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if message.len() > MAX_MESSAGE {
        return Err(format!("the message is {} bytes, past the {MAX_MESSAGE} one record carries", message.len()));
    }
    let as_public = server.compute_public_key().map_err(|_| "no public key".to_owned())?;
    let as_public = as_public.as_ref();
    let mut ikm = [0u8; 32];
    agreement::agree(server, UnparsedPublicKey::new(&ECDH_P256, p256dh), "not a P-256 key".to_owned(), |ecdh| {
        hkdf(auth, ecdh, &[b"WebPush: info\0", p256dh, as_public], &mut ikm)
    })?;
    let (mut cek, mut nonce) = ([0u8; 16], [0u8; 12]);
    hkdf(salt, &ikm, &[b"Content-Encoding: aes128gcm\0"], &mut cek)?;
    hkdf(salt, &ikm, &[b"Content-Encoding: nonce\0"], &mut nonce)?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &cek).map_err(|_| "bad key".to_owned())?);
    let mut record = Vec::with_capacity(message.len() + 17);
    record.extend_from_slice(message);
    record.push(2);
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut record)
        .map_err(|_| "encryption failed".to_owned())?;
    let mut out = Vec::with_capacity(HEADER + record.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    out.push(65);
    out.extend_from_slice(as_public);
    out.extend_from_slice(&record);
    Ok(out)
}

/// The message for `p`: what the app opens, and the disclosed fields.
pub(crate) fn message(p: &Push<'_>) -> Value {
    let mut m = json!({ "teisync": p.app_fields() });
    if let Some(d) = &p.notice.disclosed {
        m["disclosed"] = Value::Object(d.clone());
    }
    m
}

/// RFC 8030 §5.3 urgency for a class.
const fn urgency(class: NotifyClass) -> &'static str {
    match class {
        NotifyClass::Critical | NotifyClass::TimeSensitive => "high",
        NotifyClass::Background => "low",
        _ => "normal",
    }
}

/// RFC 8030 §5.4 topic: the collapse key when it is 1 to 32 base64url characters, else 32 of its SHA-256's.
fn topic(key: &str) -> String {
    if (1..=32).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return key.to_owned();
    }
    URL_SAFE_NO_PAD.encode(&Sha256::digest(key.as_bytes())[..24])
}

/// What a push service's answer means. 403 is a subscription made with another VAPID key (RFC 8292 §4.2): it will
/// never take this server's pushes, so it is forgotten too.
pub(crate) fn outcome(status: u16, after: Option<Duration>) -> Outcome {
    match status {
        200..=299 => Outcome::Sent,
        403 | 404 | 410 => Outcome::Gone,
        _ => by_status(status, format!("the push service answered HTTP {status}"), after),
    }
}

impl Pusher for WebPush {
    fn send<'a>(&'a self, p: &'a Push<'a>) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            // A target that can never be sent to is forgotten, like one the push service says is gone.
            let Some(sub) = subscription(&p.target.token) else { return Outcome::Gone };
            if !reqwest::Url::parse(&sub.endpoint).is_ok_and(|u| may_post(&u, self.allow_private)) {
                return Outcome::Gone;
            }
            let Ok(body) = serde_json::to_vec(&message(p)) else {
                return Outcome::Failed("couldn't encode the push".into());
            };
            let rng = SystemRandom::new();
            let mut salt = [0u8; 16];
            let encrypted = rng
                .fill(&mut salt)
                .map_err(|_| "no randomness".to_owned())
                .and_then(|()| agreement::PrivateKey::generate(&ECDH_P256).map_err(|_| "no key".to_owned()))
                .and_then(|server| encrypt(&sub.p256dh, &sub.auth, &body, &server, &salt));
            let encrypted = match encrypted {
                Ok(e) => e,
                Err(why) => return Outcome::Failed(why),
            };
            let token = match self.token(&sub.origin) {
                Ok(t) => t,
                Err(why) => return Outcome::Failed(why),
            };
            let mut req = self
                .client
                .post(&sub.endpoint)
                .header(reqwest::header::AUTHORIZATION, format!("vapid t={token}, k={}", self.public))
                .header(reqwest::header::CONTENT_ENCODING, "aes128gcm")
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .header("TTL", TTL_SECS.to_string())
                .header("Urgency", urgency(p.notice.class));
            if let Some(key) = &p.notice.collapse_key {
                req = req.header("Topic", topic(key));
            }
            match req.body(encrypted).send().await {
                Ok(r) => outcome(r.status().as_u16(), retry_after(r.headers())),
                Err(e) => transport(e),
            }
        })
    }

    fn sender(&self, _: TenantId, _: &str) -> &'static str {
        "webpush"
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn b64(s: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(s.replace(' ', "")).unwrap()
    }

    /// Decrypts as a user agent does (RFC 8291 §3.4): what the tests' push service and browser check.
    pub(crate) fn decrypt(ua: &agreement::PrivateKey, auth: &[u8; 16], body: &[u8]) -> Vec<u8> {
        let (salt, rest) = body.split_at(16);
        assert_eq!(&rest[..4], &RECORD_SIZE.to_be_bytes());
        assert_eq!(rest[4], 65);
        let (as_public, ct) = rest[5..].split_at(65);
        let ua_public = ua.compute_public_key().unwrap();
        let mut ikm = [0u8; 32];
        agreement::agree(ua, UnparsedPublicKey::new(&ECDH_P256, as_public), (), |ecdh| {
            hkdf(auth, ecdh, &[b"WebPush: info\0", ua_public.as_ref(), as_public], &mut ikm).map_err(|_| ())
        })
        .unwrap();
        let (mut cek, mut nonce) = ([0u8; 16], [0u8; 12]);
        hkdf(salt, &ikm, &[b"Content-Encoding: aes128gcm\0"], &mut cek).unwrap();
        hkdf(salt, &ikm, &[b"Content-Encoding: nonce\0"], &mut nonce).unwrap();
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &cek).unwrap());
        let mut buf = ct.to_vec();
        let plain = key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf).unwrap();
        assert_eq!(plain.last(), Some(&2), "one record, the last");
        plain[..plain.len() - 1].to_vec()
    }

    #[test]
    fn rfc_8291_example() {
        let plaintext = b64("V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24");
        assert_eq!(plaintext, b"When I grow up, I want to be a watermelon");
        let as_private =
            agreement::PrivateKey::from_private_key(&ECDH_P256, &b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
                .unwrap();
        let as_public = b64("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8");
        assert_eq!(as_private.compute_public_key().unwrap().as_ref(), as_public.as_slice());
        let ua_public: [u8; 65] =
            b64("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4")
                .try_into()
                .unwrap();
        let auth: [u8; 16] = b64("BTBZMqHH6r4Tts7J_aSIgg").try_into().unwrap();
        let salt: [u8; 16] = b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let body = encrypt(&ua_public, &auth, &plaintext, &as_private, &salt).unwrap();
        let header = b64("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z 9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml \
             mlMoZIIgDll6e3vCYLocInmYWAmS6Tlz AC8wEqKK6PBru3jl7A8");
        let ciphertext = b64("8pfeW0KbunFT06SuDKoJH9Ql87S1QUrd irN6GcG7sFz1y1sqLgVi1VhjVkHsUoEs bI_0LpXMuGvnzQ");
        assert_eq!(header.len(), HEADER);
        assert_eq!(body, [header, ciphertext].concat());
        // And the user agent's side opens it.
        let ua_private =
            agreement::PrivateKey::from_private_key(&ECDH_P256, &b64("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"))
                .unwrap();
        assert_eq!(decrypt(&ua_private, &auth, &body), plaintext);
    }

    #[test]
    fn a_fresh_message_opens_and_a_long_one_is_refused() {
        let ua = agreement::PrivateKey::generate(&ECDH_P256).unwrap();
        let ua_public: [u8; 65] = ua.compute_public_key().unwrap().as_ref().try_into().unwrap();
        let auth = [7u8; 16];
        let server = agreement::PrivateKey::generate(&ECDH_P256).unwrap();
        let full = vec![b'x'; MAX_MESSAGE];
        let body = encrypt(&ua_public, &auth, &full, &server, &[1; 16]).unwrap();
        assert_eq!(body.len(), RECORD_SIZE as usize, "one full record");
        assert_eq!(decrypt(&ua, &auth, &body), full);
        assert!(encrypt(&ua_public, &auth, &[0; MAX_MESSAGE + 1], &server, &[1; 16]).is_err());
        let mut not_a_point = ua_public;
        not_a_point[1] ^= 1;
        assert!(encrypt(&not_a_point, &auth, b"x", &server, &[1; 16]).is_err());
    }

    #[test]
    fn subscriptions_parse_as_browsers_give_them() {
        let ua = agreement::PrivateKey::generate(&ECDH_P256).unwrap();
        let p256dh = ua.compute_public_key().unwrap().as_ref().to_vec();
        let sub = |endpoint: &str, key: &str, auth: &str| {
            json!({ "endpoint": endpoint, "expirationTime": null, "keys": { "p256dh": key, "auth": auth } }).to_string()
        };
        let key = URL_SAFE_NO_PAD.encode(&p256dh);
        let auth = URL_SAFE_NO_PAD.encode([3u8; 16]);
        let s = subscription(&sub("https://fcm.googleapis.com/fcm/send/abc:def", &key, &auth)).unwrap();
        assert_eq!((s.origin.as_str(), s.p256dh.to_vec(), s.auth), ("https://fcm.googleapis.com", p256dh, [3; 16]));
        let padded = STANDARD.encode([3u8; 16]);
        assert!(subscription(&sub("https://push.example:8443/x", &key, &padded)).is_some(), "padded, standard");
        assert_eq!(
            subscription(&sub("https://push.example:8443/x", &key, &auth)).unwrap().origin,
            "https://push.example:8443"
        );
        assert!(subscription(&sub("ftp://push.example/x", &key, &auth)).is_none());
        assert!(subscription(&sub("https://push.example/x", &auth, &auth)).is_none(), "not a point");
        assert!(subscription(&sub("https://push.example/x", &key, &key)).is_none(), "auth is 16 bytes");
        assert!(subscription("not json").is_none());
    }

    #[test]
    fn a_vapid_token_verifies_with_the_public_key() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let t = vapid_token(&key, "https://push.example", "mailto:ops@example.com", 1_900_000_000).unwrap();
        let parts: Vec<_> = t.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(
            claims,
            json!({ "aud": "https://push.example", "exp": 1_900_000_000, "sub": "mailto:ops@example.com" })
        );
        let public = aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
            key.public_key().as_ref(),
        );
        let signed = format!("{}.{}", parts[0], parts[1]);
        public.verify(signed.as_bytes(), &URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
    }

    /// What the stand-in push service was sent: headers and body, per request.
    type Seen = std::sync::Arc<Mutex<Vec<(axum::http::HeaderMap, Vec<u8>)>>>;

    /// A push service on 127.0.0.1: `/gone` answers 410, `/busy` 429 after 7 s, anything else 201.
    async fn push_service() -> (Seen, String) {
        use axum::extract::{Path, State};
        async fn take(
            State(seen): State<Seen>,
            Path(path): Path<String>,
            h: axum::http::HeaderMap,
            body: axum::body::Bytes,
        ) -> (axum::http::StatusCode, [(&'static str, &'static str); 1]) {
            seen.lock().unwrap().push((h, body.to_vec()));
            match path.as_str() {
                "gone" => (axum::http::StatusCode::GONE, [("retry-after", "0")]),
                "busy" => (axum::http::StatusCode::TOO_MANY_REQUESTS, [("retry-after", "7")]),
                _ => (axum::http::StatusCode::CREATED, [("location", "/m/1")]),
            }
        }
        let seen: Seen = std::sync::Arc::default();
        let app = axum::Router::new().route("/push/{path}", axum::routing::post(take)).with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (seen, url)
    }

    fn vapid_pem() -> String {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
        let b64 = STANDARD.encode(pkcs8.as_ref());
        let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", lines.join("\n"))
    }

    #[tokio::test]
    async fn a_push_service_gets_an_encrypted_signed_message() {
        use teisync_foundation::{AccountId, DeviceId, SpaceId, TenantId};
        let (seen, url) = push_service().await;
        let key_file = std::env::temp_dir().join(format!("teisync-vapid-{}.pem", std::process::id()));
        std::fs::write(&key_file, vapid_pem()).unwrap();
        let config = |allow| WebPushConfig {
            subject: "mailto:ops@example.com".into(),
            key_file: Some(key_file.clone()),
            key_env: None,
            allow_private_endpoints: allow,
        };
        let sender = WebPush::new(&config(true), Duration::from_secs(5)).unwrap();
        let ua = agreement::PrivateKey::generate(&ECDH_P256).unwrap();
        let auth = [5u8; 16];
        let sub = |path: &str| {
            json!({ "endpoint": format!("{url}/push/{path}"), "keys": {
                "p256dh": URL_SAFE_NO_PAD.encode(ua.compute_public_key().unwrap().as_ref()),
                "auth": URL_SAFE_NO_PAD.encode(auth) } })
            .to_string()
        };
        let notice = teisync_server_core::Notice {
            id: "n1".into(),
            space: SpaceId::from_bytes([1; 16]),
            from: Some(AccountId::from_bytes([6; 16])),
            accounts: vec![],
            class: NotifyClass::Critical,
            collapse_key: Some("sos".into()),
            sealed: STANDARD.encode([9u8; 64]),
            disclosed: json!({ "title": "Ride" }).as_object().cloned(),
            created_ms: 1_800_000_000_000,
            done: vec![],
            scheduled: false,
            reach: vec![],
            held: 0,
        };
        let target = |path: &str| teisync_storage::PushTarget {
            device: DeviceId::from_bytes([2; 16]),
            id: "web".into(),
            platform: "webpush".into(),
            token: sub(path),
            topic: None,
            kind: "device".into(),
            updated_ms: 0,
        };
        let push = |t| Push {
            tenant: TenantId::from_bytes([3; 16]),
            account: AccountId::from_bytes([4; 16]),
            target: t,
            notice: &notice,
        };

        let ok = target("abc");
        assert_eq!(sender.send(&push(&ok)).await, Outcome::Sent);
        let (h, body) = seen.lock().unwrap()[0].clone();
        assert_eq!(h["content-encoding"], "aes128gcm");
        assert_eq!(
            (h["ttl"].to_str().unwrap(), h["urgency"].to_str().unwrap(), h["topic"].to_str().unwrap()),
            ("86400", "high", "sos")
        );
        // The message opens with the subscription's key, and is what the other senders give the app.
        let message: Value = serde_json::from_slice(&decrypt(&ua, &auth, &body)).unwrap();
        assert_eq!(message["teisync"]["sealed"], notice.sealed.as_str());
        assert_eq!(message["teisync"]["id"], "n1:02020202-0202-0202-0202-020202020202:web");
        assert_eq!(message["disclosed"], json!({ "title": "Ride" }));
        assert!(!body.windows(4).any(|w| w == b"Ride"), "encrypted");
        // The VAPID token is for the push service's origin, signed by the key whose public half it names.
        let auth_header = h["authorization"].to_str().unwrap();
        let (t, k) = auth_header.strip_prefix("vapid t=").unwrap().split_once(", k=").unwrap();
        assert_eq!(k, sender.public_key());
        let parts: Vec<_> = t.split('.').collect();
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(
            (claims["aud"].as_str(), claims["sub"].as_str()),
            (Some(url.as_str()), Some("mailto:ops@example.com"))
        );
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
            URL_SAFE_NO_PAD.decode(k).unwrap(),
        )
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &URL_SAFE_NO_PAD.decode(parts[2]).unwrap())
        .unwrap();

        // A second push reuses the token; a gone subscription is forgotten, a busy service waits as it says.
        assert_eq!(sender.send(&push(&ok)).await, Outcome::Sent);
        let second = seen.lock().unwrap()[1].0["authorization"].clone();
        assert_eq!(second, auth_header);
        let (gone, busy) = (target("gone"), target("busy"));
        assert_eq!(sender.send(&push(&gone)).await, Outcome::Gone);
        assert!(matches!(sender.send(&push(&busy)).await, Outcome::Retry(_, Some(d)) if d == Duration::from_secs(7)));
        let mut not_sub = target("abc");
        not_sub.token = "{}".into();
        assert_eq!(sender.send(&push(&not_sub)).await, Outcome::Gone, "never sendable");

        // Without the test switch, an endpoint on this machine is never posted to.
        let strict = WebPush::new(&config(false), Duration::from_secs(5)).unwrap();
        let before = seen.lock().unwrap().len();
        assert_eq!(strict.send(&push(&ok)).await, Outcome::Gone);
        assert_eq!(seen.lock().unwrap().len(), before);
        let bad = WebPushConfig { key_file: None, key_env: Some("TEISYNC_TEST_NO_SUCH_VAR".into()), ..config(true) };
        assert!(WebPush::new(&bad, Duration::from_secs(5)).is_err());
        std::fs::write(&key_file, "not a key").unwrap();
        assert!(WebPush::new(&config(true), Duration::from_secs(5)).is_err());
        let _ = std::fs::remove_file(key_file);
    }

    #[test]
    fn endpoints_on_private_networks_are_refused() {
        let ok = |u: &str, allow: bool| may_post(&reqwest::Url::parse(u).unwrap(), allow);
        for public in [
            "https://fcm.googleapis.com/fcm/send/x",
            "https://updates.push.services.mozilla.com/wpush/v2/x",
            "https://ntfy.example.org/up123",
            "https://8.8.8.8/x",
            "https://[2001:4860::8888]/x",
        ] {
            assert!(ok(public, false), "{public}");
        }
        for private in [
            "http://push.example/x",
            "https://localhost/x",
            "https://a.localhost./x",
            "https://127.0.0.1/x",
            "https://10.1.2.3/x",
            "https://192.168.1.1/x",
            "https://172.16.0.1/x",
            "https://169.254.169.254/x",
            "https://100.64.0.1/x",
            "https://0.0.0.0/x",
            "https://[::1]/x",
            "https://[fd00::1]/x",
            "https://[fe80::1]/x",
            "https://[::ffff:10.0.0.1]/x",
            "https://[64:ff9b::a9fe:a9fe]/x",
            "https://[2002:a9fe:a9fe::1]/x",
            "https://[::7f00:1]/x",
            "https://[fec0::1]/x",
            "https://198.18.0.1/x",
            "https://224.0.0.1/x",
            "https://[ff02::1]/x",
            "https://240.0.0.1/x",
            "https://[64:ff9b:1::1]/x",
            "https://[2001:db8::1]/x",
        ] {
            assert!(!ok(private, false), "{private}");
        }
        assert!(ok("https://[64:ff9b::808:808]/x", false), "NAT64 of a public address");
        assert!(ok("https://[2002:808:808::1]/x", false), "6to4 of a public address");
        assert!(ok("http://127.0.0.1:8080/x", true), "allowed for tests");
        assert!(!ok("ftp://127.0.0.1/x", true));
    }

    #[tokio::test]
    async fn names_resolve_to_public_addresses_only() {
        use reqwest::dns::Resolve as _;
        assert!(PublicOnly.resolve("localhost".parse().unwrap()).await.is_err(), "this machine only");
        assert!(PublicOnly.resolve("127.0.0.1".parse().unwrap()).await.is_err());
    }

    #[test]
    fn the_largest_notification_fits_one_record() {
        use teisync_foundation::{AccountId, DeviceId, SpaceId, TenantId};
        use teisync_server_core::notify::{MAX_COLLAPSE_KEY, MAX_DISCLOSED, MAX_SEALED};
        let mut disclosed = serde_json::Map::new();
        disclosed.insert("t".into(), "\"".repeat(250).into());
        assert!(serde_json::to_vec(&disclosed).unwrap().len() <= MAX_DISCLOSED);
        let notice = teisync_server_core::Notice {
            id: "0193a1b2-0000-7000-8000-0000000000a1".into(),
            space: SpaceId::from_bytes([1; 16]),
            from: Some(AccountId::from_bytes([6; 16])),
            accounts: vec![],
            class: NotifyClass::TimeSensitive,
            // The longest collapse key, every character escaped in JSON.
            collapse_key: Some("\\".repeat(MAX_COLLAPSE_KEY)),
            sealed: STANDARD.encode([9u8; MAX_SEALED]),
            disclosed: Some(disclosed),
            created_ms: u64::MAX,
            done: vec![],
            scheduled: false,
            reach: vec![],
            held: 0,
        };
        let target = teisync_storage::PushTarget {
            device: DeviceId::from_bytes([2; 16]),
            id: "x".repeat(64),
            platform: "webpush".into(),
            token: String::new(),
            topic: None,
            kind: "device".into(),
            updated_ms: 0,
        };
        let p = Push {
            tenant: TenantId::from_bytes([3; 16]),
            account: AccountId::from_bytes([4; 16]),
            target: &target,
            notice: &notice,
        };
        let biggest = serde_json::to_vec(&message(&p)).unwrap().len();
        assert!(biggest <= MAX_MESSAGE, "{biggest} bytes");
    }

    #[test]
    fn classes_topics_and_answers() {
        assert_eq!(
            [NotifyClass::Critical, NotifyClass::TimeSensitive, NotifyClass::Normal, NotifyClass::Background]
                .map(urgency),
            ["high", "high", "normal", "low"]
        );
        assert_eq!(topic("sos"), "sos");
        let long = topic("ride 12: rider down near km 12, please call");
        assert_eq!(long.len(), 32);
        assert!(long.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(topic(&"a".repeat(33)).len(), 32);
        assert_eq!(outcome(201, None), Outcome::Sent);
        assert_eq!(outcome(410, None), Outcome::Gone);
        assert_eq!(outcome(404, None), Outcome::Gone);
        assert!(matches!(outcome(429, Some(Duration::from_secs(9))), Outcome::Retry(_, Some(_))));
        assert!(matches!(outcome(503, None), Outcome::Retry(..)));
        assert!(matches!(outcome(413, None), Outcome::Failed(_)));
        assert_eq!(outcome(403, None), Outcome::Gone, "another VAPID key");
        assert!(matches!(outcome(401, None), Outcome::Failed(_)));
    }
}
