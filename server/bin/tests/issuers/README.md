Test-only keys for the mock issuers in `server/bin/src/config/issuer_examples.rs`. They sign tokens in tests and
nothing else; never use them anywhere real. `public-jwks.json` holds each key's public half as a JWK (without
`kid`, `use` or `alg`, which the mock issuers add per provider). Made with `openssl genpkey` (RSA 2048 and P-256)
and `openssl req -x509` for the self-signed certificates.
