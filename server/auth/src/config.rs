//! Per-tenant auth configuration. Design §8.3.

use std::fmt;

pub use jsonwebtoken::Algorithm;
use teisync_foundation::TenantId;

/// Clock leeway applied to `exp`, `nbf` and `iat` unless a tenant sets its own.
pub const DEFAULT_LEEWAY_SECS: u64 = 60;
/// A JWKS is refetched for an unknown key id at most this often (seconds), so forged key ids can't hammer the
/// issuer.
pub const JWKS_MIN_REFETCH_SECS: u64 = 30;
/// The shortest time a fetched JWKS is cached (seconds), whatever `Cache-Control` says.
pub const JWKS_MIN_CACHE_SECS: u64 = 60;
/// The longest time a fetched JWKS is cached (seconds), whatever `Cache-Control` says.
pub const JWKS_MAX_CACHE_SECS: u64 = 24 * 60 * 60;
/// How long past its cache time a JWKS keeps serving while every refresh fails (seconds), unless the tenant sets
/// its own. Past it, tokens are refused as [`crate::AuthError::KeysUnavailable`] (fail closed).
pub const JWKS_DEFAULT_MAX_STALE_SECS: u64 = 24 * 60 * 60;
/// A JWKS with more keys than this is refused as a failed fetch (issuers publish a handful).
pub const JWKS_MAX_KEYS: usize = 64;

/// How one tenant's tokens are checked.
#[derive(Clone, Debug)]
pub struct TenantConfig {
    /// The tenant the tokens belong to.
    pub tenant: TenantId,
    /// The exact `iss` value tokens carry. Must not be empty or contain a NUL byte.
    pub issuer: String,
    /// Accepted `aud` values; a token must name at least one. Must not be empty.
    pub audiences: Vec<String>,
    /// Where the verification keys come from.
    pub keys: KeySource,
    /// Clock leeway for `exp`, `nbf` and `iat` (seconds).
    pub leeway_secs: u64,
    /// The claim holding the device id (UUID text), if the issuer puts one in tokens.
    pub device_claim: Option<String>,
    /// The claim holding the tenant id (UUID text). Required when several tenants share one issuer; a token is
    /// then accepted only by the tenant its claim names.
    pub tenant_claim: Option<String>,
    /// The `sub` claim is the account id itself (UUID text) rather than a subject to derive it from. Set for the
    /// server's own session tokens ([`crate::Sessions`]), whose subject is the account they were exchanged for.
    pub subject_is_account: bool,
    /// The algorithms a token may use. Empty: whatever its key allows. Pin it (say `[EdDSA]`) when the issuer is
    /// known, so a key published for another algorithm family can never verify a token.
    pub algorithms: Vec<Algorithm>,
    /// Refuse tokens without a `kid` header. Recommended for JWKS issuers: the key is then picked, never guessed.
    pub require_kid: bool,
    /// Accepted `typ` header values, compared case-insensitively with any `application/` prefix removed (RFC 8725
    /// §3.11; RFC 9068 access tokens are `at+jwt`). Empty: any `typ`, or none. Set it so an ID token or another
    /// kind of JWT from the same issuer can't be used as an access token.
    pub token_types: Vec<String>,
    /// Claims that must be present (and not null) besides `iss`, `sub`, `aud` and `exp`, which always are. Name
    /// the device or tenant claim here to make it mandatory.
    pub required_claims: Vec<String>,
    /// Claims that must carry an exact string value (or be a list holding it), as `(claim, value)`. For issuers
    /// that mark the kind of token in a claim rather than in `typ`: Cognito's `token_use = "access"`, Keycloak's
    /// `typ = "Bearer"`, Supabase's `role = "authenticated"`.
    pub claim_values: Vec<(String, String)>,
    /// The claim that holds the audience in place of `aud`, for issuers whose access tokens carry none (Cognito's
    /// `client_id`, Clerk's `azp`). It must then name one of [`TenantConfig::audiences`], and `aud`, when the token
    /// has it anyway, must too. `None`: `aud`.
    pub audience_claim: Option<String>,
    /// Where the token's roles are, mapped into [`crate::Principal::roles`]: a top-level claim name (`roles`,
    /// `cognito:groups`) or, starting with `/`, an RFC 6901 JSON pointer (`/realm_access/roles`). A string is one
    /// role and a list gives its strings; anything else, or nothing there, means no roles (they are informational,
    /// so an odd shape never refuses a token).
    pub roles_claim: Option<String>,
}

impl TenantConfig {
    /// A tenant with the default leeway and no device or tenant claim.
    pub fn new(tenant: TenantId, issuer: impl Into<String>, audiences: Vec<String>, keys: KeySource) -> Self {
        Self {
            tenant,
            issuer: issuer.into(),
            audiences,
            keys,
            leeway_secs: DEFAULT_LEEWAY_SECS,
            device_claim: None,
            tenant_claim: None,
            subject_is_account: false,
            algorithms: Vec::new(),
            require_kid: false,
            token_types: Vec::new(),
            required_claims: Vec::new(),
            claim_values: Vec::new(),
            audience_claim: None,
            roles_claim: None,
        }
    }
}

/// Where a tenant's verification keys come from.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum KeySource {
    /// Keys given in the configuration.
    Static(Vec<StaticKey>),
    /// The issuer's JWKS endpoint. Keys are cached by `kid`; an unknown `kid` triggers a refetch (at most once per
    /// [`JWKS_MIN_REFETCH_SECS`]). `Cache-Control: max-age` sets the cache time, clamped to
    /// [[`JWKS_MIN_CACHE_SECS`], [`JWKS_MAX_CACHE_SECS`]]; `refresh_secs` is used when the response has none. A
    /// stale set keeps answering for the keys it knows while one refresh runs in the background, so no request
    /// waits on the issuer for a routine refresh. When refreshes fail the last good set keeps serving for
    /// `max_stale_secs` past its cache time, then tokens are refused (fail closed). A response over 256 KiB or
    /// with more than [`JWKS_MAX_KEYS`] keys is a failed fetch. The URL must be `https` (plain `http` only for
    /// loopback) and redirects are not followed.
    /// Only signature keys are used: RSA (RS256/384/512, PS256/384/512), EC P-256 (ES256), P-384 (ES384) and
    /// Ed25519 (EdDSA). Symmetric (`oct`) keys are ignored.
    Jwks {
        /// The JWKS URL.
        url: String,
        /// Cache time when the response sends no `max-age` (seconds).
        refresh_secs: u64,
        /// How long past its cache time the last good set serves while refreshes fail (seconds).
        max_stale_secs: u64,
    },
    /// The issuer's JWKS, found by OpenID Connect discovery: `jwks_uri` from
    /// `{issuer}/.well-known/openid-configuration`, whose `issuer` must equal the tenant's exactly (OIDC Discovery
    /// §4.3). The issuer and `jwks_uri` follow the URL rules of [`KeySource::Jwks`], which this otherwise is, and
    /// `jwks_uri` may not point at a loopback host unless the issuer is one. The document is read again on every
    /// key refresh, so a moved key endpoint is followed.
    OidcDiscovery {
        /// Cache time when the JWKS response sends no `max-age` (seconds).
        refresh_secs: u64,
        /// How long past its cache time the last good set serves while refreshes fail (seconds).
        max_stale_secs: u64,
    },
    /// A JSON object mapping key ids to PEM X.509 certificates, as Google publishes Firebase's token keys
    /// (`https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com`). Only RSA
    /// certificates are used, for `RS256`; the certificates' own dates and issuers are not checked (the document's
    /// HTTPS origin is the trust). Cached and bounded as [`KeySource::Jwks`].
    X509Certificates {
        /// The document's URL.
        url: String,
        /// Cache time when the response sends no `max-age` (seconds).
        refresh_secs: u64,
        /// How long past its cache time the last good set serves while refreshes fail (seconds).
        max_stale_secs: u64,
    },
}

/// A verification key given in the configuration.
#[derive(Clone)]
#[non_exhaustive]
pub enum StaticKey {
    /// An Ed25519 public key; tokens use `EdDSA`.
    Ed25519 {
        /// The key id tokens name in `kid`; `None` matches any.
        kid: Option<String>,
        /// The 32-byte public key.
        public_key: [u8; 32],
    },
    /// An RSA public key in PEM (`PUBLIC KEY` or `RSA PUBLIC KEY`); tokens use `RS256`.
    Rs256Pem {
        /// The key id tokens name in `kid`; `None` matches any.
        kid: Option<String>,
        /// The PEM text.
        pem: String,
    },
    /// A P-256 public key in PEM; tokens use `ES256`.
    Es256Pem {
        /// The key id tokens name in `kid`; `None` matches any.
        kid: Option<String>,
        /// The PEM text.
        pem: String,
    },
    /// **Development only.** A shared HMAC secret (at least 32 bytes); tokens use `HS256`. Anyone holding the
    /// secret can mint tokens for any account, so never use it in production.
    Hs256DevOnly {
        /// The key id tokens name in `kid`; `None` matches any.
        kid: Option<String>,
        /// The shared secret.
        secret: Vec<u8>,
    },
}

impl fmt::Debug for StaticKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, kid) = match self {
            Self::Ed25519 { kid, .. } => ("Ed25519", kid),
            Self::Rs256Pem { kid, .. } => ("Rs256Pem", kid),
            Self::Es256Pem { kid, .. } => ("Es256Pem", kid),
            Self::Hs256DevOnly { kid, .. } => ("Hs256DevOnly", kid),
        };
        f.debug_struct(name).field("kid", kid).finish_non_exhaustive()
    }
}
