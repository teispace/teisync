-- API keys for server devices (#191): `tsk_<id>_<secret>`, of which only SHA-256 of the secret is stored. A key signs
-- in as one account's device; ended_ms is when it stops working (revoked now, or later after a rotation's grace).
CREATE TABLE IF NOT EXISTS api_keys (
    id         bytea   NOT NULL PRIMARY KEY,
    tenant_id  bytea   NOT NULL,
    account_id bytea   NOT NULL,
    device_id  bytea   NOT NULL,
    name       text    NOT NULL,
    hash       bytea   NOT NULL,
    read_only  boolean NOT NULL,
    created_ms bigint  NOT NULL,
    expires_ms bigint,
    ended_ms   bigint
);
CREATE INDEX IF NOT EXISTS api_keys_account ON api_keys (tenant_id, account_id, created_ms);
CREATE INDEX IF NOT EXISTS api_keys_tenant ON api_keys (tenant_id, created_ms);
