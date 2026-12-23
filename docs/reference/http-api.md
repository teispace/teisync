# HTTP API

Generated from [`docs/openapi.json`](../openapi.json), the OpenAPI 3.1 description of the server's HTTP API, which
the server's tests keep equal to the code (`teisync-server openapi` prints the description of the binary at hand).
The sync protocol itself runs over the WebSocket at `/v1/sync` (its messages are the protobufs of `crates/proto`)
and isn't part of this description. Request and response bodies are on [Schemas](http-api-schemas.md).

For a client in your backend's language, generate one from the same file: `clients/` in the repository has
TypeScript and Python clients that CI generates and smoke-tests against a running server.

<!-- teisync:openapi -->
