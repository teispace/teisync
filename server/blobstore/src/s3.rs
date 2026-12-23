//! S3-compatible object stores through `object_store`.
//!
//! Uploads are S3 POST policies by default ([`S3Upload::Post`]): the device sends a `multipart/form-data` form
//! whose signed policy holds the object's key, a `content-length-range` and, when the files API names one, the
//! `Content-Type`, so the store itself refuses a larger object or another type. Stores without POST policies
//! (Cloudflare R2: the default for an `r2.cloudflarestorage.com` endpoint) take presigned PUTs ([`S3Upload::Put`]),
//! which bind neither, as do devices too old to send forms; the files API's commit check is then the only limit.

use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use object_store::ObjectStoreExt;
use object_store::aws::{AmazonS3, AmazonS3Builder, AmazonS3ConfigKey};
use object_store::path::Path;
use object_store::signer::Signer;
use sha2::Sha256;

use crate::{BlobStore, BlobStoreError, ObjectStream, Presigned, PutLimits, check_key, now_ms};

/// How devices upload to the bucket.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum S3Upload {
    /// S3 POST policies: the store enforces the size and type (AWS, MinIO, GCS interop).
    #[default]
    Post,
    /// Presigned PUTs, for stores without POST policies (R2); the size and type are checked at commit only.
    Put,
}

/// An S3 bucket (AWS, R2, MinIO…). Configure with the usual `AWS_*` variables or the builder.
#[derive(Debug)]
pub struct S3BlobStore {
    s3: AmazonS3,
    bucket: String,
    region: String,
    upload: S3Upload,
}

fn backend(e: impl std::fmt::Display) -> BlobStoreError {
    BlobStoreError::Backend(e.to_string())
}

impl S3BlobStore {
    /// A store for `bucket`, reading credentials, region and endpoint from `AWS_*` environment variables.
    pub fn from_env(bucket: &str) -> Result<Self, BlobStoreError> {
        Self::from_builder(AmazonS3Builder::from_env().with_bucket_name(bucket))
    }

    /// A store from a configured builder. Uploads are POST policies, or PUTs on a Cloudflare R2 endpoint, which
    /// has no POST policies.
    pub fn from_builder(b: AmazonS3Builder) -> Result<Self, BlobStoreError> {
        let bucket = b.get_config_value(&AmazonS3ConfigKey::Bucket).unwrap_or_default();
        // object_store's own default.
        let region = b.get_config_value(&AmazonS3ConfigKey::Region).unwrap_or_else(|| "us-east-1".to_owned());
        let r2 = b.get_config_value(&AmazonS3ConfigKey::Endpoint).is_some_and(|e| is_r2(&e));
        let upload = if r2 { S3Upload::Put } else { S3Upload::Post };
        Ok(Self { s3: b.build().map_err(backend)?, bucket, region, upload })
    }

    /// How devices upload (POST policies, or PUTs on R2).
    pub const fn upload(&self) -> S3Upload {
        self.upload
    }

    /// Uploads through `upload` instead of the default.
    #[must_use]
    pub const fn with_upload(mut self, upload: S3Upload) -> Self {
        self.upload = upload;
        self
    }

    async fn sign(&self, method: &'static str, key: &str, ttl: Duration) -> Result<Presigned, BlobStoreError> {
        check_key(key)?;
        let m = if method == "PUT" { object_store::signer::Method::PUT } else { object_store::signer::Method::GET };
        let url = self.s3.signed_url(m, &Path::from(key), ttl).await.map_err(backend)?;
        Ok(Presigned {
            method,
            url: url.to_string(),
            headers: Vec::new(),
            fields: Vec::new(),
            expires_at_ms: now_ms() + ttl.as_millis() as u64,
        })
    }

    /// A POST policy upload of `key` within `limits`.
    async fn post(&self, key: &str, limits: PutLimits<'_>, ttl: Duration) -> Result<Presigned, BlobStoreError> {
        check_key(key)?;
        // The bucket's URL is the object's without the key (keys need no escaping: `check_key`).
        let object = self.s3.signed_url(object_store::signer::Method::GET, &Path::from(key), ttl).await;
        let mut url = object.map_err(backend)?;
        url.set_query(None);
        let path = url.path().strip_suffix(key).map(|p| p.trim_end_matches('/').to_owned());
        let Some(path) = path else { return Err(BlobStoreError::Backend("unexpected object URL".into())) };
        url.set_path(if path.is_empty() { "/" } else { &path });
        let cred = self.s3.credentials().get_credential().await.map_err(backend)?;
        let now = now_ms();
        let form = PostForm {
            bucket: &self.bucket,
            key,
            region: &self.region,
            key_id: &cred.key_id,
            secret: &cred.secret_key,
            token: cred.token.as_deref(),
            limits,
            now_ms: now,
            expires_ms: now + ttl.as_millis() as u64,
        };
        Ok(Presigned {
            method: "POST",
            url: url.to_string(),
            headers: Vec::new(),
            fields: form.fields()?,
            expires_at_ms: form.expires_ms,
        })
    }
}

impl BlobStore for S3BlobStore {
    async fn presign_put(&self, key: &str, limits: PutLimits<'_>, ttl: Duration) -> Result<Presigned, BlobStoreError> {
        match self.upload {
            S3Upload::Post if limits.form => self.post(key, limits, ttl).await,
            _ => {
                let mut p = self.sign("PUT", key, ttl).await?;
                // Not signed, so not enforced; it sets the object's type.
                if let Some(t) = limits.content_type {
                    p.headers.push(("content-type".to_owned(), t.to_owned()));
                }
                Ok(p)
            }
        }
    }

    async fn presign_get(&self, key: &str, ttl: Duration) -> Result<Presigned, BlobStoreError> {
        self.sign("GET", key, ttl).await
    }

    async fn get(&self, key: &str) -> Result<Option<ObjectStream>, BlobStoreError> {
        use futures_util::{StreamExt, TryStreamExt};
        check_key(key)?;
        match self.s3.get(&Path::from(key)).await {
            Ok(r) => Ok(Some(r.into_stream().map_err(backend).boxed())),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(backend(e)),
        }
    }

    async fn head(&self, key: &str) -> Result<Option<u64>, BlobStoreError> {
        check_key(key)?;
        match self.s3.head(&Path::from(key)).await {
            Ok(m) => Ok(Some(m.size)),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(backend(e)),
        }
    }

    async fn delete(&self, key: &str) -> Result<(), BlobStoreError> {
        check_key(key)?;
        match self.s3.delete(&Path::from(key)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(backend(e)),
        }
    }

    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), BlobStoreError> {
        check_key(key)?;
        self.s3.put(&Path::from(key), bytes.into()).await.map(drop).map_err(backend)
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>, BlobStoreError> {
        use futures_util::TryStreamExt;
        use object_store::ObjectStore;
        check_key(prefix)?;
        let listed: Vec<_> = self.s3.list(Some(&Path::from(prefix))).try_collect().await.map_err(backend)?;
        let mut out: Vec<String> = listed.into_iter().map(|m| m.location.to_string()).collect();
        out.sort();
        Ok(out)
    }

    async fn delete_prefix(&self, prefix: &str) -> Result<u64, BlobStoreError> {
        use futures_util::StreamExt;
        use object_store::ObjectStore;
        check_key(prefix)?;
        let listed = self.s3.list(Some(&Path::from(prefix))).map(|m| m.map(|m| m.location)).boxed();
        let mut deleted = self.s3.delete_stream(listed);
        let mut n = 0u64;
        while let Some(r) = deleted.next().await {
            match r {
                Ok(_) => n += 1,
                // Gone already, by another delete.
                Err(object_store::Error::NotFound { .. }) => {}
                Err(e) => return Err(backend(e)),
            }
        }
        Ok(n)
    }
}

/// An S3 POST policy upload, signed with Signature Version 4.
#[derive(Debug)]
pub(crate) struct PostForm<'a> {
    pub(crate) bucket: &'a str,
    pub(crate) key: &'a str,
    pub(crate) region: &'a str,
    pub(crate) key_id: &'a str,
    pub(crate) secret: &'a str,
    pub(crate) token: Option<&'a str>,
    pub(crate) limits: PutLimits<'a>,
    pub(crate) now_ms: u64,
    pub(crate) expires_ms: u64,
}

impl PostForm<'_> {
    /// The policy document: the bucket, the key, `content-length-range` from 0 to the limit, the `Content-Type`
    /// when the limits name one, and the signature's own fields.
    pub(crate) fn policy(&self) -> serde_json::Value {
        let (date, stamp) = amz_date(self.now_ms);
        let mut conditions = vec![
            serde_json::json!({ "bucket": self.bucket }),
            serde_json::json!({ "key": self.key }),
            serde_json::json!(["content-length-range", 0, self.limits.max_bytes]),
        ];
        if let Some(t) = self.limits.content_type {
            conditions.push(serde_json::json!({ "Content-Type": t }));
        }
        conditions.push(serde_json::json!({ "x-amz-algorithm": "AWS4-HMAC-SHA256" }));
        conditions.push(serde_json::json!({ "x-amz-credential": self.credential(&date) }));
        conditions.push(serde_json::json!({ "x-amz-date": stamp }));
        if let Some(t) = self.token {
            conditions.push(serde_json::json!({ "x-amz-security-token": t }));
        }
        serde_json::json!({ "expiration": iso8601(self.expires_ms), "conditions": conditions })
    }

    fn credential(&self, date: &str) -> String {
        format!("{}/{date}/{}/s3/aws4_request", self.key_id, self.region)
    }

    /// The form fields, in the order the device sends them (the file goes last).
    pub(crate) fn fields(&self) -> Result<Vec<(String, String)>, BlobStoreError> {
        use base64::Engine;
        if self
            .limits
            .content_type
            .is_some_and(|t| t.is_empty() || t.len() > 255 || t.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(BlobStoreError::BadContentType);
        }
        let (date, stamp) = amz_date(self.now_ms);
        let policy = serde_json::to_vec(&self.policy()).map_err(backend)?;
        let policy = base64::engine::general_purpose::STANDARD.encode(policy);
        let key = signing_key(self.secret, &date, self.region, "s3");
        let signature = hex(&hmac(&key, policy.as_bytes()));
        let mut out = vec![("key".to_owned(), self.key.to_owned())];
        if let Some(t) = self.limits.content_type {
            out.push(("Content-Type".to_owned(), t.to_owned()));
        }
        out.push(("x-amz-algorithm".to_owned(), "AWS4-HMAC-SHA256".to_owned()));
        out.push(("x-amz-credential".to_owned(), self.credential(&date)));
        out.push(("x-amz-date".to_owned(), stamp));
        if let Some(t) = self.token {
            out.push(("x-amz-security-token".to_owned(), t.to_owned()));
        }
        out.push(("policy".to_owned(), policy));
        out.push(("x-amz-signature".to_owned(), signature));
        Ok(out)
    }
}

/// Whether `endpoint` is Cloudflare R2's (`https://<account>.r2.cloudflarestorage.com`, or a jurisdiction's
/// `<account>.eu.r2.cloudflarestorage.com`).
fn is_r2(endpoint: &str) -> bool {
    let host = endpoint.split("://").nth(1).unwrap_or(endpoint).split(['/', ':']).next().unwrap_or("");
    host.to_ascii_lowercase().ends_with(".r2.cloudflarestorage.com")
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    // HMAC takes a key of any length.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// The Signature Version 4 signing key for `date` (`YYYYMMDD`), `region` and `service`.
pub(crate) fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let k = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    hmac(&k, b"aws4_request")
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut out, x| {
        let _ = write!(out, "{x:02x}");
        out
    })
}

/// The UTC civil date and time of Unix milliseconds: (year, month, day, hour, minute, second).
fn civil(ms: u64) -> (i64, u32, u32, u32, u32, u32) {
    let secs = ms / 1000;
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day, (rem / 3600) as u32, (rem % 3600 / 60) as u32, (rem % 60) as u32)
}

/// `YYYYMMDD` and `YYYYMMDDTHHMMSSZ`.
fn amz_date(ms: u64) -> (String, String) {
    let (y, mo, d, h, mi, s) = civil(ms);
    let date = format!("{y:04}{mo:02}{d:02}");
    let stamp = format!("{date}T{h:02}{mi:02}{s:02}Z");
    (date, stamp)
}

/// `YYYY-MM-DDTHH:MM:SS.000Z`, as a POST policy's expiration.
fn iso8601(ms: u64) -> String {
    let (y, mo, d, h, mi, s) = civil(ms);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.000Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_utc_civil_time() {
        assert_eq!(amz_date(0), ("19700101".into(), "19700101T000000Z".into()));
        // 2024-02-29 12:34:56 UTC.
        assert_eq!(amz_date(1_709_210_096_000), ("20240229".into(), "20240229T123456Z".into()));
        assert_eq!(iso8601(1_709_210_096_000), "2024-02-29T12:34:56.000Z");
    }

    #[test]
    fn r2_endpoints_are_known() {
        assert!(is_r2("https://abc123.r2.cloudflarestorage.com"));
        assert!(is_r2("https://abc123.eu.r2.cloudflarestorage.com/"));
        assert!(!is_r2("https://s3.eu-central-1.amazonaws.com"));
        assert!(!is_r2("https://minio.example.com:9000"));
        assert!(!is_r2("https://r2.cloudflarestorage.com.evil.example"));
    }

    #[test]
    fn the_signing_key_matches_aws() {
        // The example in AWS's Signature Version 4 documentation ("Examples of how to derive a signing key").
        let k = signing_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20120215", "us-east-1", "iam");
        assert_eq!(hex(&k), "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d");
    }

    #[test]
    fn the_policy_binds_the_key_size_and_type() {
        let form = PostForm {
            bucket: "files",
            key: "t/b/1/d",
            region: "eu-west-1",
            key_id: "AKID",
            secret: "secret",
            token: Some("session"),
            limits: PutLimits::typed(1000, "image/png"),
            now_ms: 1_709_210_096_000,
            expires_ms: 1_709_210_996_000,
        };
        let policy = form.policy();
        assert_eq!(policy["expiration"], "2024-02-29T12:49:56.000Z");
        let c = policy["conditions"].as_array().unwrap();
        assert!(c.contains(&serde_json::json!({ "bucket": "files" })));
        assert!(c.contains(&serde_json::json!({ "key": "t/b/1/d" })));
        assert!(c.contains(&serde_json::json!(["content-length-range", 0, 1000])));
        assert!(c.contains(&serde_json::json!({ "Content-Type": "image/png" })));
        assert!(c.contains(&serde_json::json!({ "x-amz-credential": "AKID/20240229/eu-west-1/s3/aws4_request" })));
        assert!(c.contains(&serde_json::json!({ "x-amz-security-token": "session" })));
        let fields = form.fields().unwrap();
        let names: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "key",
                "Content-Type",
                "x-amz-algorithm",
                "x-amz-credential",
                "x-amz-date",
                "x-amz-security-token",
                "policy",
                "x-amz-signature"
            ]
        );
        // The signature is over the base64 policy with the day's signing key.
        let get = |n: &str| fields.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()).unwrap();
        let key = signing_key("secret", "20240229", "eu-west-1", "s3");
        assert_eq!(get("x-amz-signature"), hex(&hmac(&key, get("policy").as_bytes())));
        // No type: no condition on it.
        let open = PostForm { limits: PutLimits::bytes(5), token: None, ..form };
        let c = open.policy()["conditions"].as_array().unwrap().clone();
        assert!(!c.iter().any(|v| v.get("Content-Type").is_some() || v.get("x-amz-security-token").is_some()));
        let bad = PostForm { limits: PutLimits::typed(5, "image/png\r\nx"), ..open };
        assert!(matches!(bad.fields(), Err(BlobStoreError::BadContentType)));
    }
}
