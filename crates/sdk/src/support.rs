//! Support access (#191): a support operator of the app asks to act for this account, read-only unless the request
//! says otherwise, for a bounded time. Nothing happens until the user approves on one of their devices:
//! [`crate::Client::support_requests`] lists the requests (pending and past, with who asks, why, for how long, and
//! when the access was last used), [`crate::Client::approve_support`] and [`crate::Client::deny_support`] decide a
//! pending one, and [`crate::Client::revoke_support`] ends one at any time (its access stops at once). Only the
//! person's own sign-in may decide: not an API key, not support access itself.

use serde_json::Value as Json;
use teisync_foundation::DeviceId;

use crate::Error;
use crate::http::json as answer;
use crate::scheduled::Api;

/// Where a support request stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SupportStatus {
    /// Waiting for this account's answer.
    Pending,
    /// Nobody answered in time.
    Lapsed,
    /// Approved, and the access is on until [`SupportRequest::ends_ms`].
    Active,
    /// Approved, and the access has ended.
    Ended,
    /// Turned down.
    Denied,
    /// Ended early, by this account or the app.
    Revoked,
}

impl SupportStatus {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "lapsed" => Self::Lapsed,
            "active" => Self::Active,
            "ended" => Self::Ended,
            "denied" => Self::Denied,
            "revoked" => Self::Revoked,
            _ => return None,
        })
    }
}

/// A support operator's request to act for this account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportRequest {
    /// Its id, for [`crate::Client::approve_support`], [`crate::Client::deny_support`] and
    /// [`crate::Client::revoke_support`].
    pub id: String,
    /// Who asks, as the app names its staff member.
    pub operator: String,
    /// Why, as the operator put it.
    pub reason: String,
    /// The access may only read (the default); `false` means it may also write as this account.
    pub read_only: bool,
    /// Where it stands.
    pub status: SupportStatus,
    /// When it was asked for (Unix milliseconds, the server's clock).
    pub created_ms: u64,
    /// When a pending request lapses.
    pub expires_ms: u64,
    /// When it was decided.
    pub decided_ms: Option<u64>,
    /// When the access ends (or ended).
    pub ends_ms: Option<u64>,
    /// When the access last signed in.
    pub used_ms: Option<u64>,
    /// The device the access signs in as; it shows among the account's devices while in use.
    pub device: DeviceId,
}

fn shown(r: &Json) -> Option<SupportRequest> {
    let ms = |k: &str| r.get(k).and_then(Json::as_u64);
    Some(SupportRequest {
        id: r.get("id")?.as_str()?.to_owned(),
        operator: r.get("operator")?.as_str()?.to_owned(),
        reason: r.get("reason")?.as_str()?.to_owned(),
        read_only: r.get("read_only")?.as_bool()?,
        status: SupportStatus::parse(r.get("status")?.as_str()?)?,
        created_ms: ms("created_ms")?,
        expires_ms: ms("expires_ms")?,
        decided_ms: ms("decided_ms"),
        ends_ms: ms("ends_ms"),
        used_ms: ms("used_ms"),
        device: r.get("device")?.as_str()?.parse().ok()?,
    })
}

/// A request id as the server writes it: 32 lowercase hex digits.
fn check_id(id: &str) -> Result<(), Error> {
    if id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        Ok(())
    } else {
        Err(Error::NotConfigured("not a support request id"))
    }
}

impl Api {
    pub(crate) async fn support_requests(&self) -> Result<Vec<SupportRequest>, Error> {
        let url = format!("{}/v1/support/requests", self.url);
        let out = answer(self.http.get(url).bearer_auth(&self.token).send().await).await?;
        let list = out.get("requests").and_then(Json::as_array).ok_or_else(|| Error::Server {
            status: 502,
            message: "the server sent no list".into(),
            kind: None,
            retry_after_ms: None,
        })?;
        Ok(list.iter().filter_map(shown).collect())
    }

    /// `decision` is `approve`, `deny` or `revoke`.
    pub(crate) async fn support_decide(&self, id: &str, decision: &str) -> Result<(), Error> {
        check_id(id)?;
        let url = format!("{}/v1/support/requests/{id}/{decision}", self.url);
        answer(self.http.post(url).bearer_auth(&self.token).send().await).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn requests_read_from_the_server_and_ids_are_checked() {
        let r = serde_json::json!({
            "id": "00112233445566778899aabbccddeeff", "operator": "ana@support", "reason": "ticket 42",
            "read_only": true, "status": "active", "created_ms": 1, "expires_ms": 2, "decided_ms": 3, "ends_ms": 4,
            "used_ms": null, "device": "0193a1b2-0000-7000-8000-0000000000d1",
        });
        let s = shown(&r).unwrap();
        assert_eq!((s.status, s.decided_ms, s.used_ms), (SupportStatus::Active, Some(3), None));
        assert!(shown(&serde_json::json!({ "id": "x" })).is_none());
        assert!(check_id("00112233445566778899aabbccddeeff").is_ok());
        for bad in ["", "../x", "00112233445566778899AABBCCDDEEFF", "0011"] {
            assert!(check_id(bad).is_err(), "{bad}");
        }
    }
}
