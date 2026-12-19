//! The HTTP client the files and keys APIs share: rustls on aws-lc-rs with post-quantum key exchange first and the
//! webpki roots (the same on every platform, [`crate::tls`]), a fixed user agent, and JSON errors mapped to
//! [`Error`].

use std::time::Duration;

use crate::Error;

fn tls() -> rustls::ClientConfig {
    crate::tls::client_config(rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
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

/// The response's JSON body, or the server's refusal as [`Error::Server`], with the wait it asked for: the body's
/// `retry_after_ms`, else the `Retry-After` header's whole seconds.
pub(crate) async fn json(r: Result<reqwest::Response, reqwest::Error>) -> Result<serde_json::Value, Error> {
    let r = r.map_err(|e| Error::Network(e.to_string()))?;
    let status = r.status();
    let header = retry_after_header(r.headers());
    let body: serde_json::Value = r.json().await.unwrap_or(serde_json::Value::Null);
    if status.is_success() {
        Ok(body)
    } else {
        let message = body.get("error").and_then(|m| m.as_str()).unwrap_or_default().to_owned();
        let kind = body.get("kind").and_then(|k| k.as_str()).and_then(crate::ErrorKind::from_code);
        let retry_after_ms = body.get("retry_after_ms").and_then(serde_json::Value::as_u64).or(header);
        Err(Error::Server { status: status.as_u16(), message, kind, retry_after_ms })
    }
}

/// A `Retry-After` header's delay in milliseconds, when it names whole seconds (an HTTP date isn't read).
fn retry_after_header(h: &reqwest::header::HeaderMap) -> Option<u64> {
    let secs: u64 = h.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim().parse().ok()?;
    Some(secs.saturating_mul(1000))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::{Read, Write};
    use std::time::Duration;

    use super::*;

    /// A one-request server on a local port that answers `response` verbatim; its URL.
    fn answer_once(response: String) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            s.write_all(response.as_bytes()).unwrap();
        });
        format!("http://{addr}/")
    }

    fn too_many(headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 429 Too Many Requests\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n{headers}\r\n{body}",
            body.len()
        )
    }

    async fn refusal(response: String) -> Error {
        let url = answer_once(response);
        json(client().unwrap().get(url).send().await).await.unwrap_err()
    }

    #[tokio::test]
    async fn a_rate_limit_names_the_wait_from_its_body() {
        let body = r#"{"error":"slow down","kind":"quota","retry_after_ms":1500}"#;
        let e = refusal(too_many("retry-after: 2\r\n", body)).await;
        assert!(
            matches!(
                &e,
                Error::Server { status: 429, kind: Some(crate::ErrorKind::Quota), retry_after_ms: Some(1500), .. }
            ),
            "{e:?}"
        );
        assert_eq!(e.retry_after(), Some(Duration::from_millis(1500)));
        assert_eq!(e.kind(), crate::ErrorKind::Quota);
    }

    #[tokio::test]
    async fn a_rate_limit_without_a_body_wait_uses_the_header() {
        let e = refusal(too_many("retry-after: 3\r\n", r#"{"error":"slow down"}"#)).await;
        assert!(matches!(&e, Error::Server { status: 429, kind: None, retry_after_ms: Some(3000), .. }), "{e:?}");
        assert_eq!(e.retry_after(), Some(Duration::from_secs(3)));
    }

    #[tokio::test]
    async fn a_refusal_without_a_wait_names_none() {
        let e = refusal(too_many("", r#"{"error":"slow down"}"#)).await;
        assert_eq!(e.retry_after(), None);
        assert_eq!(Error::Network("down".into()).retry_after(), None);
    }
}
