# Clients for the HTTP API

`docs/openapi.json` describes the server's HTTP API in OpenAPI 3.1: the admin API (`/v1/admin`) and the routes
devices and people call. The server binary's tests keep it equal to the handlers, and `server/bin/tests/openapi.rs`
checks it against a running server. `teisync-server openapi` prints the same description from a binary.

The clients are generated, not committed. CI (`clients` in `.github/workflows/ci.yml`) generates them with the
generators pinned here, runs each one's smoke test against a running server, and uploads them as the
`clients-<commit>` artefact (#196 has the reasons).

| Language | Generator (pinned) | Smoke test |
|---|---|---|
| TypeScript | `openapi-typescript` 7.13.0 (types) and `openapi-fetch` 0.17.0 (a typed `fetch`), `typescript/package-lock.json` | `typescript/smoke.ts` |
| Python | `openapi-python-client` 0.30.0, `python/requirements.txt` | `python/smoke.py` |

Each smoke test, with the server's admin token, makes a space with an admin as its first member, adds a writer, lists
both, and checks that a bad id is refused with 400. With the tenant's own admin token (`[[admin.tenant]]`), it makes
a pull feed of that tenant before the space, leases the events the space made and acknowledges them, and checks that
the token is refused (403) on another tenant.

## Generating them yourself

```sh
cargo build -p teisync-server
export TEISYNC_URL=http://127.0.0.1:18080 TEISYNC_TENANT=0193a1b2-0000-7000-8000-000000000001 \
  TEISYNC_ADMIN_TOKEN=a-smoke-test-admin-token-long-enough-1234 \
  TEISYNC_TENANT_ADMIN_TOKEN=a-smoke-test-tenant-own-admin-token-5678
clients/serve.sh target/debug/teisync-server     # a throwaway server on SQLite; kill the process it names after

cd clients/typescript && npm ci && npm run generate && npm run check && npm run smoke && cd ../..

python3 -m venv /tmp/gen && /tmp/gen/bin/pip install -r clients/python/requirements.txt
/tmp/gen/bin/openapi-python-client generate --path docs/openapi.json --config clients/python/config.yaml \
  --meta pdm --output-path /tmp/teisync-client
python3 -m venv /tmp/smoke && /tmp/smoke/bin/pip install /tmp/teisync-client
/tmp/smoke/bin/python -I clients/python/smoke.py
```

## Using them

TypeScript, with `schema.d.ts` from the artefact (or `npm run generate`) next to your code:

```ts
import createClient from "openapi-fetch";
import type { paths } from "./schema.d.ts";

const teisync = createClient<paths>({ baseUrl: "http://127.0.0.1:8080", headers: { Authorization: `Bearer ${token}` } });
const { data, error } = await teisync.GET("/v1/admin/spaces/{space}/members", {
  params: { path: { space }, query: { tenant } },
});
```

Python, with the package from the artefact installed:

```python
from teisync_client import AuthenticatedClient
from teisync_client.api.admin_spaces import list_members

client = AuthenticatedClient(base_url="http://127.0.0.1:8080", token=token)
page = list_members.sync(space, client=client, tenant=tenant)
```

The Python generator leaves out the answer of `GET /v1/admin/spaces/{space}/export` (JSON lines or a zip, media
types it doesn't read): call it with the httpx client underneath (`client.get_httpx_client()`) and stream the body.

Other languages (Go, Java, Kotlin, .NET, PHP, Ruby): run a generator of your choice on `docs/openapi.json`, for
example [openapi-generator](https://openapi-generator.tech). It needs Java, and its OpenAPI 3.1 support is partial, so
check what it makes of `type: ["string", "null"]` fields.

Errors answer `{"error": "…"}` (JSON), or plain text when a body or query doesn't parse (400, 413, 415, 422). A
429 carries `Retry-After` (seconds) and `retry_after_ms`, and a 503 carries `Retry-After` when the server knows when to
try again. Lists are pages: pass a page's `next` as `after`.
