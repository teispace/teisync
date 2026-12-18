//! [`AwsKms`]: an AWS KMS key that seals the files of a key directory, in place of a master key.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use object_store::aws::{AmazonS3Builder, AwsAuthorizer, AwsCredentialProvider};
use object_store::client::{HttpRequest, HttpRequestBody};
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use teisync_crypto::keys::Secret as Secret32;
use teisync_foundation::FieldKeyName;
use zeroize::Zeroizing;

use crate::dir::Sealer;
use crate::{CipherError, CipherFuture, hex};

/// The largest answer read: KMS's are a few hundred bytes.
const MAX_ANSWER: usize = 64 * 1024;

/// Which KMS key, and how to reach it.
#[derive(Clone, Debug)]
pub struct AwsKmsConfig {
    /// The key's ARN, id or alias (`alias/teisync-fields`): a symmetric encryption key.
    pub key_id: String,
    /// Its region.
    pub region: String,
    /// Another address for KMS: a VPC endpoint, or a stand-in on this machine. `None`: the region's public one.
    pub endpoint: Option<String>,
    /// How long one request may take.
    pub timeout: Duration,
}

/// An AWS KMS key sealing field keys (`Encrypt` and `Decrypt`). It is one key for all of them, so KMS alone can't
/// destroy one person's: the sealed keys go in a [`crate::KeyDir`], which can.
///
/// Credentials come from the usual `AWS_*` variables or the machine's role, and need `kms:Encrypt` and `kms:Decrypt`
/// on the key. The encryption context holds a hash of the field key's name, as CloudTrail records contexts in clear.
pub struct AwsKms {
    http: reqwest::Client,
    credentials: AwsCredentialProvider,
    url: String,
    config: AwsKmsConfig,
}

impl std::fmt::Debug for AwsKms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsKms").field("config", &self.config).finish_non_exhaustive()
    }
}

impl AwsKms {
    /// A client for the key in `config`, with credentials from the environment. Connects at the first call.
    pub fn from_env(config: AwsKmsConfig) -> Result<Self, CipherError> {
        // The same credential chain as for files in S3; no bucket is ever asked for.
        let chain = AmazonS3Builder::from_env().with_bucket_name("unused").with_region(&config.region).build();
        let chain = chain.map_err(|_| CipherError::Refused("no AWS credentials".into()))?;
        Self::new(config, chain.credentials().clone())
    }

    /// A client for the key in `config`, with these credentials.
    pub fn new(config: AwsKmsConfig, credentials: AwsCredentialProvider) -> Result<Self, CipherError> {
        let bad = |why: &str| CipherError::Refused(why.into());
        if config.region.is_empty() || !config.region.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(bad("region isn't an AWS region"));
        }
        if config.key_id.is_empty() {
            return Err(bad("key_id is empty"));
        }
        let url = config.endpoint.clone().unwrap_or_else(|| format!("https://kms.{}.amazonaws.com", config.region));
        crate::check_address(&url)?;
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| bad("no HTTP client"))?;
        Ok(Self { http, credentials, url: format!("{}/", url.trim_end_matches('/')), config })
    }

    /// The encryption context: what a sealed key is bound to.
    fn context(name: &FieldKeyName) -> Json {
        json!({ "teisync-field-key": hex(&Sha256::digest(name.to_bytes())) })
    }

    /// Sends `body` (wiped afterwards) and returns the answer's bytes (wiped when dropped). The HTTP client keeps a
    /// copy of the body while it sends it, as any would.
    async fn call(&self, action: &str, body: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, CipherError> {
        let credential = self.credentials.get_credential().await.map_err(|_| {
            // The cause may name what was tried, and with which keys.
            CipherError::Unavailable("AWS credentials aren't available".into())
        })?;
        // Signed over the body's hash, so the signer needs no copy of it.
        let mut signed = HttpRequest::new(HttpRequestBody::empty());
        *signed.method_mut() = reqwest::Method::POST;
        *signed.uri_mut() = self.url.parse().map_err(|_| CipherError::Refused("endpoint isn't a URL".into()))?;
        let headers = signed.headers_mut();
        headers.insert("content-type", reqwest::header::HeaderValue::from_static("application/x-amz-json-1.1"));
        let target = format!("TrentService.{action}").parse();
        headers.insert("x-amz-target", target.map_err(|_| CipherError::Refused("a request".into()))?);
        AwsAuthorizer::new(&credential, "kms", &self.config.region)
            .try_authorize(&mut signed, Some(&Sha256::digest(&*body)))
            .map_err(|_| CipherError::Refused("the AWS request couldn't be signed".into()))?;

        let down = |e: reqwest::Error| CipherError::Unavailable(format!("AWS KMS: {}", e.without_url()));
        let request = self.http.post(&self.url).headers(signed.headers().clone()).body(body.to_vec());
        let mut answer = request.send().await.map_err(down)?;
        let status = answer.status();
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = answer.chunk().await.map_err(down)? {
            if bytes.len() + chunk.len() > MAX_ANSWER {
                return Err(CipherError::Unavailable("AWS KMS sent too long an answer".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        if status.is_success() {
            return Ok(bytes);
        }
        // An error holds no key.
        let parsed = serde_json::from_slice::<Json>(&bytes).unwrap_or_default();
        // `AccessDeniedException`, maybe behind a namespace and `#`. The message may name the key's account: left out.
        let kind = parsed["__type"].as_str().unwrap_or_default().rsplit('#').next().unwrap_or_default();
        let kind: String = kind.chars().filter(char::is_ascii_alphanumeric).take(64).collect();
        let busy = ["Throttling", "LimitExceeded", "KeyUnavailable", "DependencyTimeout", "KMSInternal"];
        let why = format!("AWS KMS answered {status} {kind}");
        if status.is_client_error() && status.as_u16() != 429 && !busy.iter().any(|b| kind.starts_with(b)) {
            Err(CipherError::Refused(why.trim_end().into()))
        } else {
            Err(CipherError::Unavailable(why.trim_end().into()))
        }
    }

    async fn seal_key(&self, name: &FieldKeyName, key: &Secret32) -> Result<Vec<u8>, CipherError> {
        let plain = Zeroizing::new(STANDARD.encode(key.expose()));
        let key_id = serde_json::to_string(&self.config.key_id).map_err(|_| CipherError::Refused("key_id".into()))?;
        // By hand, into a buffer that is wiped: the key's base64 needs no escaping.
        let body = Zeroizing::new(
            format!(
                r#"{{"KeyId":{key_id},"Plaintext":"{}","EncryptionContext":{}}}"#,
                plain.as_str(),
                Self::context(name)
            )
            .into_bytes(),
        );
        let answer = self.call("Encrypt", body).await?;
        let answer = serde_json::from_slice::<Json>(&answer).unwrap_or_default();
        let sealed = answer["CiphertextBlob"].as_str().and_then(|b| STANDARD.decode(b).ok());
        sealed.ok_or_else(|| CipherError::Unavailable("AWS KMS sent no ciphertext".into()))
    }

    async fn open_key(&self, name: &FieldKeyName, sealed: &[u8]) -> Result<Secret32, CipherError> {
        let body = json!({
            "KeyId": self.config.key_id, "CiphertextBlob": STANDARD.encode(sealed),
            "EncryptionContext": Self::context(name),
        });
        let body = Zeroizing::new(serde_json::to_vec(&body).map_err(|_| CipherError::Refused("a request".into()))?);
        let answer = self.call("Decrypt", body).await?;
        // Borrowed from the answer, which is wiped, rather than copied into a value that isn't.
        let plain = serde_json::from_slice::<Opened<'_>>(&answer).ok().and_then(|o| STANDARD.decode(o.plaintext).ok());
        let plain = plain.map(Zeroizing::new);
        plain
            .and_then(|p| <[u8; 32]>::try_from(p.as_slice()).ok())
            .map(Secret32::from_bytes)
            .ok_or_else(|| CipherError::Unavailable("AWS KMS sent no key".into()))
    }
}

/// A Decrypt answer, read in place.
#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Opened<'a> {
    #[serde(borrow)]
    plaintext: &'a str,
}

impl Sealer for AwsKms {
    fn seal<'a>(&'a self, name: &'a FieldKeyName, key: &'a Secret32) -> CipherFuture<'a, Vec<u8>> {
        Box::pin(self.seal_key(name, key))
    }

    fn open<'a>(&'a self, name: &'a FieldKeyName, sealed: &'a [u8]) -> CipherFuture<'a, Secret32> {
        Box::pin(self.open_key(name, sealed))
    }
}
