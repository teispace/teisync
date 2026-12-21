//! teisync server auth: turns the token a device sends in `Hello` into a [`Principal`]. Design §8.1, §8.3.
//!
//! Tokens are JWTs from any OIDC or JWT issuer. Each tenant names its issuer, audiences, keys and claim mapping
//! ([`TenantConfig`]); [`TenantAuthenticator`] picks the tenant by the token's `iss` (and an optional tenant claim),
//! checks the signature against static keys or the issuer's JWKS (fetched and cached), then checks `exp`, `nbf`,
//! `iat`, `iss` and `aud`. The account is derived from (tenant, issuer, subject) by [`account_id`], so the same
//! person always maps to the same [`AccountId`] without a lookup table.
//!
//! Tokens travel only inside the `Hello` frame, never in URLs (§6.1). This crate never logs a token and never puts
//! any part of one (claims included) into an error message.
//!
//! What this crate does not do: it ignores keys embedded in the token header (`jwk`, `jku`, `x5u`, `x5c`), never
//! accepts `alg: none`, and never accepts HMAC tokens against keys from a JWKS.

mod api_key;
mod config;
mod error;
mod jwks;
mod keys;
mod sessions;
mod tenant;

use std::future::Future;

use teisync_foundation::{AccountId, DeviceId, TenantId};

pub use api_key::{
    API_KEY_PREFIX, NewApiKey, OpaqueKind, api_key_hash, hashes_match, new_api_key, new_opaque, new_opaque_for,
    parse_api_key, parse_opaque,
};
pub use config::{
    Algorithm, DEFAULT_LEEWAY_SECS, JWKS_DEFAULT_MAX_STALE_SECS, JWKS_MAX_CACHE_SECS, JWKS_MAX_KEYS,
    JWKS_MIN_CACHE_SECS, JWKS_MIN_REFETCH_SECS, KeySource, StaticKey, TenantConfig,
};
pub use error::AuthError;
pub use sessions::{AccessToken, RefreshToken, SESSION_DEVICE_CLAIM, SESSION_TENANT_CLAIM, Sessions};
pub use tenant::TenantAuthenticator;

/// The User-Agent sent when fetching an issuer's JWKS.
pub const USER_AGENT: &str = concat!("teisync/", env!("CARGO_PKG_VERSION"));

/// Who a request comes from, after the token checked out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    /// The tenant whose issuer signed the token.
    pub tenant: TenantId,
    /// The account, derived from (tenant, issuer, subject) by [`account_id`].
    pub account: AccountId,
    /// The token's `sub` claim, as the issuer wrote it.
    pub subject: String,
    /// The device, when the tenant maps a device claim and the token carries it.
    pub device: Option<DeviceId>,
    /// When the token expires (Unix milliseconds). A session must re-authenticate before then.
    pub expires_at_ms: u64,
    /// The token's scopes (`scope`, space-separated, or `scp`), in token order.
    pub scopes: Vec<String>,
    /// The token's roles, from the tenant's [`TenantConfig::roles_claim`], in token order; empty when it maps none.
    /// Informational: access checks use teisync's own space roles, not these.
    pub roles: Vec<String>,
    /// The credential may only read: on sync, only reading frames; over HTTP, only routes marked as reads (a
    /// read-only API key, #191).
    pub read_only: bool,
    /// When a connection must sign in again although the credential stays valid (Unix milliseconds): a backstop
    /// for long-lived credentials such as API keys, whose revocation is checked at sign-in. The connection then
    /// closes with `retry`, so the device reconnects on its own. `None` for tokens that simply expire.
    pub renew_at_ms: Option<u64>,
    /// What signed in: a person's token, an API key, or support access acting for the account.
    pub credential: Credential,
}

/// The kind of credential behind a [`Principal`]. Some actions (approving support access, say) take a person's own
/// token only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Credential {
    /// A token from an issuer, or a session the server issued for one: the person themself.
    #[default]
    Token,
    /// An API key of a server device (#191).
    ApiKey,
    /// Support access the user approved, acting for them (RFC 8693's actor, #191).
    Support {
        /// Who acts, as the app's backend named its staff member.
        operator: String,
    },
}

/// Checks a bearer token and says who it belongs to.
///
/// Server code is generic over this trait (static dispatch). `now_ms` is the server's Unix time in milliseconds; it
/// is passed in so validation and key caching are deterministic in tests and simulation.
pub trait Authenticator: Send + Sync + 'static {
    /// The principal for `token`, or why it was refused. [`AuthError::kind`] says whether to retry.
    fn authenticate(&self, token: &str, now_ms: u64) -> impl Future<Output = Result<Principal, AuthError>> + Send;
}

/// The account id for `subject` at `issuer` in `tenant`: the first 16 bytes of
/// `SHA-256("teisync/v1/account" ‖ tenant ‖ issuer ‖ 0x00 ‖ subject)`, with the tenant as its 16 bytes and the issuer
/// and subject as UTF-8.
///
/// **Frozen.** Stored data is keyed by this id; changing the derivation would orphan every account. The same subject
/// at another issuer or in another tenant is a different account.
pub fn account_id(tenant: TenantId, issuer: &str, subject: &str) -> AccountId {
    AccountId::derived(tenant, issuer, subject)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_id_is_frozen() {
        // Golden vector: if this changes, every stored account changes. Don't.
        let id = account_id(TenantId::from_bytes([7; 16]), "https://issuer.example", "user-1");
        assert_eq!(id.to_string(), GOLDEN);
    }

    const GOLDEN: &str = "112755ff-a20d-02e9-6b73-3d5c1908d2bb";
}
