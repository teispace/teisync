#!/usr/bin/env python3
"""The production rehearsal's $EDITOR: where docs/operations.md has a person edit a file ("${EDITOR:-nano}" .env),
this makes the edits that person would, for a machine with no public name. Each edit checks the line it changes is
there, so a template that changes shape fails the rehearsal instead of being edited wrong.

Environment: TEISYNC_REHEARSAL_DOMAIN, TEISYNC_REHEARSAL_ISSUER, and REHEARSAL_ISSUER_PUB (the issuer's P-256
public key, PEM).
"""

import os
import re
import sys


def sub(text, pattern, repl, what):
    out, n = re.subn(pattern, repl, text, count=1, flags=re.M)
    if n != 1:
        sys.exit(f"edit.py: {what}: no line matches {pattern!r}")
    return out


def env_file(text):
    domain = os.environ["TEISYNC_REHEARSAL_DOMAIN"]
    text = sub(text, r"^TEISYNC_DOMAIN=$", f"TEISYNC_DOMAIN={domain}", ".env")
    # No public name: Caddy issues from its own CA.
    text = sub(text, r"^ACME_EMAIL=$", "ACME_EMAIL=internal", ".env")
    text = sub(text, r"^TEISYNC_IMAGE=.*$", "TEISYNC_IMAGE=teisync-server:rehearsal", ".env")
    return text


TENANT = '''[[tenants]]
id = "0193a1b2-0000-7000-8000-000000000001"
issuer = "{issuer}"
audiences = ["teisync"]
es256_pem = ["""
{key}"""]
algorithms = ["ES256"]
token_types = ["at+jwt"]
tenant_claim = "tid"
required_claims = ["tid"]
'''

NOTIFY = '''
# The rehearsal's push senders: an APNs key from .env (checked at start, never sent to), FCM through the stand-in.
[notify]
poll_ms = 200
[notify.apns]
team_id = "TEAM123456"
key_id = "KEY1234567"
key_env = "TEISYNC_APNS_KEY"
[notify.fcm]
credentials_env = "TEISYNC_FCM_CREDENTIALS"
url = "http://teisync-fakes:8000"
'''


def config(text):
    domain = os.environ["TEISYNC_REHEARSAL_DOMAIN"]
    text = sub(text, r'^# schema = "/etc/teisync/schema.toml"$', 'schema = "/etc/teisync/schema.toml"', "schema")
    text = sub(text, r'^public_url = "https://sync\.example\.com"$', f'public_url = "https://{domain}"', "[files]")
    # The example's tenant (an identity service with a JWKS) becomes the app's backend signing its own tokens, as
    # in examples/auth/own-jwt.toml: from its [[tenants]] line to the blank line that ends the entry.
    with open(os.environ["REHEARSAL_ISSUER_PUB"]) as f:
        key = f.read()
    tenant = TENANT.format(issuer=os.environ["TEISYNC_REHEARSAL_ISSUER"], key=key)
    text = sub(text, r"^\[\[tenants\]\]\n(?:.+\n)+", tenant.replace("\\", "\\\\"), "[[tenants]]")
    return text + NOTIFY


def main():
    path = sys.argv[1]
    name = os.path.basename(path)
    with open(path) as f:
        text = f.read()
    if name == ".env":
        text = env_file(text)
    elif name == "teisync.toml":
        text = config(text)
    else:
        sys.exit(f"edit.py: the rehearsal has no edits for {name}")
    with open(path, "w") as f:
        f.write(text)
    print(f"edit.py: edited {path}")


main()
