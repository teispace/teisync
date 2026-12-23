change: §8.1: the HTTP API (admin and device routes) is described in OpenAPI 3.1, generated from the handlers (`docs/openapi.json`, `teisync-server openapi`); tests fail when a route has no description, when the committed file is stale, or when a running server answers outside it
why: Backends in any language call the admin API (#196)
