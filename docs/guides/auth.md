# Sign-in providers

teisync doesn't run accounts or passwords. Each tenant trusts one or more identity providers: a device connects
with a token from the app's sign-in, and the server checks it against the tenant's `[[tenants]]` entry (issuer,
audience, keys, algorithms, token type) on every connection. The account id is derived from the tenant, the issuer
and the token's subject, the same way on the server and on devices.

`examples/auth/` has an entry per provider. CI runs each against a mock issuer of that provider's shape: a
real-looking token passes, and a wrong audience or issuer, an expired token, `alg: none`, HMAC signed with the
public key, another key's signature and the provider's other kinds of token are refused. Copy the entry for your
provider into `teisync.toml` and replace the placeholders.

What each one pins, and the mapping keys (`audience_claim`, `claim_values`, `roles_claim`), are in
[Running in production § Identity providers](../operations.md#identity-providers).

- **Short-lived ID tokens** (Sign in with Apple): turn on `[sessions]` and exchange the provider's token for a server
  session (`POST /v1/auth/exchange`, then `/v1/auth/refresh`).
- **Development:** `hs256_dev_secret` signs with a shared secret, and works only with `TEISYNC_ALLOW_DEV_SECRETS=1`
  ([A server in five minutes](../getting-started/server.md)). Never in production.
- **Several issuers:** list the tenant once per issuer. The same person at two issuers is two accounts.

## Auth0

```toml
{{#include ../../examples/auth/auth0.toml}}
```

## Clerk

```toml
{{#include ../../examples/auth/clerk.toml}}
```

## Amazon Cognito

```toml
{{#include ../../examples/auth/cognito.toml}}
```

## Firebase Authentication

```toml
{{#include ../../examples/auth/firebase.toml}}
```

## Keycloak

```toml
{{#include ../../examples/auth/keycloak.toml}}
```

## Supabase Auth

```toml
{{#include ../../examples/auth/supabase.toml}}
```

## Your own JWTs

```toml
{{#include ../../examples/auth/own-jwt.toml}}
```

**In the design:** [§8.3 Auth and tenancy](../design.md#83-auth-and-tenancy). Threats and mitigations:
[security model § Authentication](../security-model.md#61-authentication-serverauth).
