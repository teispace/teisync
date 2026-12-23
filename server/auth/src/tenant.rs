//! The multi-tenant authenticator: picks the tenant by issuer, verifies, validates and maps claims.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use jsonwebtoken::{Header, Validation};
use serde_json::{Map, Value};
use teisync_foundation::{DeviceId, TenantId};

use crate::config::{KeySource, TenantConfig};
use crate::error::{AuthError, from_jwt};
use crate::jwks::{Jwks, Locator};
use crate::keys::VerifyKey;
use crate::{Authenticator, Principal, account_id};

/// Tokens longer than this are refused before any parsing.
const MAX_TOKEN_BYTES: usize = 16 * 1024;

type Claims = Map<String, Value>;

enum Keys {
    Static(Vec<VerifyKey>),
    Jwks(Arc<Jwks>),
}

struct Tenant {
    cfg: TenantConfig,
    keys: Keys,
}

/// Authenticates tokens for any number of tenants, each with its own issuer, audiences and keys.
///
/// The tenant is picked by the token's `iss`. A tenant may trust several issuers (one config each, say Apple and
/// Google sign-in); the same subject at two issuers is two accounts. Several tenants may share an issuer only when
/// each sets [`TenantConfig::tenant_claim`]; the token's claim then names the tenant.
pub struct TenantAuthenticator {
    tenants: Vec<Tenant>,
}

impl fmt::Debug for TenantAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantAuthenticator").field("tenants", &self.tenants.len()).finish()
    }
}

impl TenantAuthenticator {
    /// Checks the configurations and builds the authenticator. JWKS are fetched lazily, on the first token.
    pub fn new(configs: Vec<TenantConfig>) -> Result<Self, AuthError> {
        let mut seen = HashSet::new();
        let mut by_issuer: HashMap<&str, Vec<&TenantConfig>> = HashMap::new();
        for c in &configs {
            if !seen.insert((c.tenant, c.issuer.as_str())) {
                return Err(AuthError::Config(format!("tenant {} lists issuer {:?} twice", c.tenant, c.issuer)));
            }
            if c.issuer.is_empty() || c.issuer.contains('\0') {
                return Err(AuthError::Config(format!("tenant {}: the issuer is empty or has a NUL", c.tenant)));
            }
            if c.audiences.is_empty() || c.audiences.iter().any(String::is_empty) {
                return Err(AuthError::Config(format!("tenant {}: at least one audience is required", c.tenant)));
            }
            if c.token_types.iter().chain(&c.required_claims).any(|s| s.trim().is_empty()) {
                return Err(AuthError::Config(format!("tenant {}: an empty token type or required claim", c.tenant)));
            }
            let names = c.claim_values.iter().map(|(name, _)| name).chain(&c.audience_claim).chain(&c.roles_claim);
            if names.into_iter().any(|s| s.trim().is_empty()) {
                return Err(AuthError::Config(format!("tenant {}: an empty claim name", c.tenant)));
            }
            by_issuer.entry(c.issuer.as_str()).or_default().push(c);
        }
        for shared in by_issuer.values().filter(|v| v.len() > 1) {
            if shared.iter().any(|c| c.tenant_claim.is_none()) {
                return Err(AuthError::Config("tenants that share an issuer must each set a tenant claim".into()));
            }
        }
        let tenants = configs
            .into_iter()
            .map(|cfg| {
                let keys = match &cfg.keys {
                    KeySource::Static(list) => {
                        if list.is_empty() {
                            return Err(AuthError::Config(format!("tenant {}: no static keys", cfg.tenant)));
                        }
                        Keys::Static(list.iter().map(VerifyKey::from_static).collect::<Result<_, _>>()?)
                    }
                    KeySource::Jwks { url, refresh_secs, max_stale_secs } => {
                        Keys::Jwks(Arc::new(Jwks::new(Locator::jwks(url)?, *refresh_secs, *max_stale_secs)?))
                    }
                    KeySource::OidcDiscovery { refresh_secs, max_stale_secs } => Keys::Jwks(Arc::new(Jwks::new(
                        Locator::discovery(&cfg.issuer)?,
                        *refresh_secs,
                        *max_stale_secs,
                    )?)),
                    KeySource::X509Certificates { url, refresh_secs, max_stale_secs } => {
                        Keys::Jwks(Arc::new(Jwks::new(Locator::x509(url)?, *refresh_secs, *max_stale_secs)?))
                    }
                };
                Ok(Tenant { cfg, keys })
            })
            .collect::<Result<_, AuthError>>()?;
        Ok(Self { tenants })
    }

    fn pick(&self, unverified: &Claims) -> Result<&Tenant, AuthError> {
        let iss = match unverified.get("iss") {
            Some(Value::String(s)) => s.as_str(),
            Some(_) => return Err(AuthError::InvalidClaim("iss")),
            None => return Err(AuthError::MissingClaim("iss")),
        };
        self.tenants
            .iter()
            .filter(|t| t.cfg.issuer == iss)
            .find(|t| match &t.cfg.tenant_claim {
                None => true,
                Some(claim) => unverified
                    .get(claim)
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<TenantId>().ok())
                    .is_some_and(|id| id == t.cfg.tenant),
            })
            .ok_or(AuthError::UnknownIssuer)
    }
}

impl Authenticator for TenantAuthenticator {
    async fn authenticate(&self, token: &str, now_ms: u64) -> Result<Principal, AuthError> {
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(AuthError::Malformed);
        }
        let header = jsonwebtoken::decode_header(token).map_err(|_| AuthError::Malformed)?;
        let unverified: Claims =
            jsonwebtoken::dangerous::insecure_decode_claims(token).map_err(|_| AuthError::Malformed)?;
        let tenant = self.pick(&unverified)?;
        check_header(&header, &tenant.cfg)?;
        let kid = header.kid.as_deref();
        let claims = match &tenant.keys {
            Keys::Static(keys) => verify(token, &header, keys, &tenant.cfg)?,
            Keys::Jwks(jwks) => {
                let set = jwks.keys_for(kid, now_ms).await?;
                verify(token, &header, &set.keys, &tenant.cfg)?
            }
        };
        principal(&tenant.cfg, &claims, now_ms)
    }
}

/// The tenant's header rules, checked before any key is looked up (so a refused token never triggers a fetch).
fn check_header(header: &Header, cfg: &TenantConfig) -> Result<(), AuthError> {
    // Keys come only from the tenant's configuration: a token that carries or points to its own key is refused
    // (RFC 8725 §3.10), as is one with critical extensions this server doesn't implement (RFC 7515 §4.1.11).
    let carried = [
        ("jku", header.jku.is_some()),
        ("jwk", header.jwk.is_some()),
        ("x5u", header.x5u.is_some()),
        ("x5c", header.x5c.is_some()),
        ("crit", header.crit.is_some()),
    ];
    if let Some((name, _)) = carried.into_iter().find(|(_, present)| *present) {
        return Err(AuthError::InvalidClaim(name));
    }
    if !cfg.algorithms.is_empty() && !cfg.algorithms.contains(&header.alg) {
        return Err(AuthError::DisallowedAlgorithm);
    }
    if cfg.require_kid && header.kid.as_deref().is_none_or(str::is_empty) {
        return Err(AuthError::MissingClaim("kid"));
    }
    if !cfg.token_types.is_empty() {
        let typ = header.typ.as_deref().ok_or(AuthError::MissingClaim("typ"))?;
        let bare = |t: &str| {
            let lower = t.trim().to_ascii_lowercase();
            lower.strip_prefix("application/").map_or_else(|| lower.clone(), str::to_owned)
        };
        let typ = bare(typ);
        if !cfg.token_types.iter().any(|t| bare(t) == typ) {
            return Err(AuthError::InvalidClaim("typ"));
        }
    }
    Ok(())
}

/// Verifies the signature with the first matching key and checks `iss` and `aud`.
fn verify(token: &str, header: &Header, keys: &[VerifyKey], cfg: &TenantConfig) -> Result<Claims, AuthError> {
    let matching: Vec<&VerifyKey> = keys
        .iter()
        .filter(|k| match (header.kid.as_deref(), k.kid.as_deref()) {
            (Some(want), Some(have)) => want == have,
            _ => true,
        })
        .collect();
    if matching.is_empty() {
        return Err(AuthError::UnknownKey);
    }
    let usable: Vec<&VerifyKey> = matching.into_iter().filter(|k| k.algs.contains(&header.alg)).collect();
    if usable.is_empty() {
        return Err(AuthError::DisallowedAlgorithm);
    }
    let mut v = Validation::new(header.alg);
    v.set_issuer(&[&cfg.issuer]);
    if cfg.audience_claim.is_some() {
        // Checked in `principal`, against the named claim (and `aud`, when present).
        v.set_required_spec_claims(&["exp", "iss", "sub"]);
        v.validate_aud = false;
    } else {
        v.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
        v.set_audience(&cfg.audiences);
    }
    // Time is checked below against the caller's clock, not the system's.
    v.validate_exp = false;
    v.validate_nbf = false;
    v.leeway = cfg.leeway_secs;
    for k in usable {
        match jsonwebtoken::decode::<Claims>(token, &k.key, &v) {
            Ok(data) => return Ok(data.claims),
            Err(e) => match from_jwt(&e) {
                // Another key with the same (or no) kid may still verify it.
                AuthError::BadSignature => {}
                other => return Err(other),
            },
        }
    }
    Err(AuthError::BadSignature)
}

/// Checks the times and maps verified claims to a principal.
fn principal(cfg: &TenantConfig, claims: &Claims, now_ms: u64) -> Result<Principal, AuthError> {
    let now = now_ms / 1000;
    let leeway = cfg.leeway_secs;
    let exp = numeric(claims, "exp")?.ok_or(AuthError::MissingClaim("exp"))?;
    if now >= exp.saturating_add(leeway) {
        return Err(AuthError::Expired);
    }
    for name in ["nbf", "iat"] {
        if numeric(claims, name)?.is_some_and(|t| t > now.saturating_add(leeway)) {
            return Err(AuthError::NotYetValid);
        }
    }
    if cfg.required_claims.iter().any(|c| claims.get(c).is_none_or(Value::is_null)) {
        return Err(AuthError::MissingClaim("required"));
    }
    if let Some(name) = &cfg.audience_claim {
        let named = claims.get(name).ok_or(AuthError::MissingClaim("aud"))?;
        let ours = |v: &Value| strings(v, "aud").map(|list| list.iter().any(|a| cfg.audiences.iter().any(|w| w == a)));
        if !ours(named)? || !claims.get("aud").map_or(Ok(true), ours)? {
            return Err(AuthError::WrongAudience);
        }
    }
    for (name, want) in &cfg.claim_values {
        let ok = match claims.get(name) {
            Some(Value::String(s)) => s == want,
            Some(Value::Array(list)) => list.iter().any(|v| v.as_str() == Some(want)),
            _ => false,
        };
        if !ok {
            return Err(AuthError::WrongClaimValue);
        }
    }
    let subject = match claims.get("sub") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(_) => return Err(AuthError::InvalidClaim("sub")),
        None => return Err(AuthError::MissingClaim("sub")),
    };
    let device = match cfg.device_claim.as_deref().and_then(|c| claims.get(c)) {
        None => None,
        Some(Value::String(s)) => Some(s.parse::<DeviceId>().map_err(|_| AuthError::InvalidClaim("device"))?),
        Some(_) => return Err(AuthError::InvalidClaim("device")),
    };
    let account = if cfg.subject_is_account {
        subject.parse().map_err(|_| AuthError::InvalidClaim("sub"))?
    } else {
        account_id(cfg.tenant, &cfg.issuer, &subject)
    };
    Ok(Principal {
        tenant: cfg.tenant,
        account,
        subject,
        device,
        expires_at_ms: exp.saturating_mul(1000),
        scopes: scopes(claims),
        roles: roles(cfg, claims),
        read_only: false,
        renew_at_ms: None,
        credential: crate::Credential::Token,
    })
}

/// A string, or a list of strings, as a list; anything else is an invalid `name` claim.
fn strings<'a>(v: &'a Value, name: &'static str) -> Result<Vec<&'a str>, AuthError> {
    match v {
        Value::String(s) => Ok(vec![s.as_str()]),
        Value::Array(list) => list.iter().map(|v| v.as_str().ok_or(AuthError::InvalidClaim(name))).collect(),
        _ => Err(AuthError::InvalidClaim(name)),
    }
}

/// The roles at the tenant's [`TenantConfig::roles_claim`]: a claim name, or an RFC 6901 pointer from `/`. A string
/// is one role, a list gives its strings, anything else none.
fn roles(cfg: &TenantConfig, claims: &Claims) -> Vec<String> {
    let Some(at) = cfg.roles_claim.as_deref() else { return Vec::new() };
    let found = match at.strip_prefix('/') {
        None => claims.get(at),
        Some(pointer) => {
            let mut steps = pointer.split('/').map(|s| s.replace("~1", "/").replace("~0", "~"));
            let first = steps.next().unwrap_or_default();
            steps.fold(claims.get(&first), |v, step| match v {
                Some(Value::Object(m)) => m.get(&step),
                Some(Value::Array(list)) => step.parse::<usize>().ok().and_then(|i| list.get(i)),
                _ => None,
            })
        }
    };
    match found {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
        _ => Vec::new(),
    }
}

/// A NumericDate claim in whole seconds; `None` when absent.
fn numeric(claims: &Claims, name: &'static str) -> Result<Option<u64>, AuthError> {
    match claims.get(name) {
        None => Ok(None),
        Some(Value::Number(n)) => match (n.as_u64(), n.as_f64()) {
            (Some(v), _) => Ok(Some(v)),
            (None, Some(f)) if f.is_finite() && f >= 0.0 && f < u64::MAX as f64 => Ok(Some(f as u64)),
            _ => Err(AuthError::InvalidClaim(name)),
        },
        Some(_) => Err(AuthError::InvalidClaim(name)),
    }
}

/// Scopes from `scope` (space-separated, OAuth 2.0) or `scp` (a list or a string).
fn scopes(claims: &Claims) -> Vec<String> {
    let words = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    match (claims.get("scope"), claims.get("scp")) {
        (Some(Value::String(s)), _) | (None, Some(Value::String(s))) => words(s),
        (None, Some(Value::Array(list))) => list.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
        _ => Vec::new(),
    }
}
