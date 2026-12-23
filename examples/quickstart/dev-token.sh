#!/usr/bin/env bash
# Prints a sign-in token for the getting-started server: an HS256 JWT for subject $1 (default "alice"), valid for a
# day, signed with the development secret in teisync.toml. Development only: a real app gets tokens from its
# identity provider (docs/guides/auth.md).
set -euo pipefail
subject="${1:-alice}"
issuer="https://auth.quickstart.test"
secret="a development secret of at least thirty-two bytes"
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
now="$(date +%s)"
header="$(printf '{"alg":"HS256","typ":"JWT"}' | b64url)"
payload="$(printf '{"iss":"%s","sub":"%s","aud":"teisync","iat":%d,"exp":%d}' "$issuer" "$subject" "$now" \
  "$((now + 86400))" | b64url)"
signature="$(printf '%s.%s' "$header" "$payload" | openssl dgst -sha256 -hmac "$secret" -binary | b64url)"
printf '%s.%s.%s\n' "$header" "$payload" "$signature"
