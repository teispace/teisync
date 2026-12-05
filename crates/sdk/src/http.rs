//! The HTTP client the files and keys APIs share: rustls with ring and the webpki roots (the same on every
//! platform), a fixed user agent, and JSON errors mapped to [`Error`].

use std::sync::Arc;
use std::time::Duration;

use crate::Error;

/// A rustls client config with ring and the webpki roots.
fn tls() -> rustls::ClientConfig {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_or_else(
        |_| rustls::ClientConfig::builder().with_root_certificates(roots.clone()).with_no_client_auth(),
        |b| b.with_root_certificates(roots.clone()).with_no_client_auth(),
    )
}

/// A new HTTP client.
pub(crate) fn client() -> Result<reqwest::Client, Error> {
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls())
        .user_agent(concat!("teisync/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| Error::Network(e.to_string()))
}

/// Lowercase hex.
pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Bytes from hex.
#[cfg(feature = "private")]
pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// The response's JSON body, or the server's refusal as [`Error::Server`].
#[cfg(feature = "private")]
pub(crate) async fn json(r: Result<reqwest::Response, reqwest::Error>) -> Result<serde_json::Value, Error> {
    let r = r.map_err(|e| Error::Network(e.to_string()))?;
    let status = r.status();
    let body: serde_json::Value = r.json().await.unwrap_or(serde_json::Value::Null);
    if status.is_success() {
        Ok(body)
    } else {
        let message = body.get("error").and_then(|m| m.as_str()).unwrap_or_default().to_owned();
        let kind = body.get("kind").and_then(|k| k.as_str()).and_then(crate::ErrorKind::from_code);
        Err(Error::Server { status: status.as_u16(), message, kind })
    }
}
