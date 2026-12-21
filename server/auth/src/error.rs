//! Why a token was refused. Messages never contain the token or any of its claims.

use teisync_foundation::ErrorKind;

/// Why authentication failed. Messages are fixed text: they never include the token, its claims or key material,
/// so they are safe to log and to send to the device.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuthError {
    /// Not a well-formed JWT (or larger than the size limit, or an unknown algorithm such as `none`).
    #[error("the token is malformed")]
    Malformed,
    /// No configured tenant has the token's issuer (and tenant claim).
    #[error("the token's issuer is not configured")]
    UnknownIssuer,
    /// No key of the issuer matches the token's key id.
    #[error("no key of the issuer matches the token")]
    UnknownKey,
    /// The token's algorithm is not allowed for the matching keys (HMAC against a public key, for one).
    #[error("the token's algorithm is not allowed")]
    DisallowedAlgorithm,
    /// The signature doesn't verify.
    #[error("the token's signature is invalid")]
    BadSignature,
    /// `exp` has passed, beyond the leeway.
    #[error("the token has expired")]
    Expired,
    /// `nbf` or `iat` is in the future, beyond the leeway.
    #[error("the token is not valid yet")]
    NotYetValid,
    /// `aud` names none of the tenant's audiences.
    #[error("the token is not for this audience")]
    WrongAudience,
    /// `iss` doesn't match the tenant's issuer.
    #[error("the token's issuer does not match")]
    WrongIssuer,
    /// A required claim is missing (the claim's name).
    #[error("the token lacks the `{0}` claim")]
    MissingClaim(&'static str),
    /// A claim has the wrong type or value (the claim's name).
    #[error("the token's `{0}` claim is invalid")]
    InvalidClaim(&'static str),
    /// A claim lacks the exact value the tenant requires ([`crate::TenantConfig::claim_values`]).
    #[error("a claim does not have its required value")]
    WrongClaimValue,
    /// An API key that is unknown, revoked, rotated away, expired or has the wrong secret (one answer for all, so
    /// the key's state isn't told to whoever holds a guess).
    #[error("the API key is not valid")]
    InvalidApiKey,
    /// The issuer's keys could not be fetched and no cached key matches. Temporary.
    #[error("the issuer's keys are unavailable")]
    KeysUnavailable,
    /// The auth configuration is invalid (never caused by a token).
    #[error("invalid auth configuration: {0}")]
    Config(String),
}

impl AuthError {
    /// The stable error kind: [`ErrorKind::Retry`] when keys could not be fetched, [`ErrorKind::Invalid`] for a bad
    /// configuration, and [`ErrorKind::Unauthorized`] for every token problem.
    pub const fn kind(&self) -> ErrorKind {
        match self {
            Self::KeysUnavailable => ErrorKind::Retry,
            Self::Config(_) => ErrorKind::Invalid,
            _ => ErrorKind::Unauthorized,
        }
    }
}

/// Maps a `jsonwebtoken` failure to an [`AuthError`] without carrying any of its text along.
pub(crate) fn from_jwt(e: &jsonwebtoken::errors::Error) -> AuthError {
    use jsonwebtoken::errors::ErrorKind as K;
    match e.kind() {
        K::InvalidSignature | K::InvalidEcdsaKey | K::InvalidEddsaKey | K::InvalidRsaKey(_) | K::InvalidKeyFormat => {
            AuthError::BadSignature
        }
        K::InvalidAlgorithm | K::MissingAlgorithm | K::UnsupportedAlgorithm => AuthError::DisallowedAlgorithm,
        K::InvalidIssuer => AuthError::WrongIssuer,
        K::InvalidAudience => AuthError::WrongAudience,
        K::ExpiredSignature => AuthError::Expired,
        K::ImmatureSignature => AuthError::NotYetValid,
        K::MissingRequiredClaim(c) => AuthError::MissingClaim(claim_name(c)),
        K::InvalidClaimFormat(c) => AuthError::InvalidClaim(claim_name(c)),
        _ => AuthError::Malformed,
    }
}

fn claim_name(c: &str) -> &'static str {
    match c {
        "exp" => "exp",
        "nbf" => "nbf",
        "iss" => "iss",
        "sub" => "sub",
        "aud" => "aud",
        _ => "claims",
    }
}
