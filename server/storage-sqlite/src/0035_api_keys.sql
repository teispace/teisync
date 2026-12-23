-- API keys for server devices (#191): `tsk_<id>_<secret>`, of which only SHA-256 of the secret is stored. A key signs
-- in as one account's device; ended_ms is when it stops working (revoked now, or later after a rotation's grace).
CREATE TABLE IF NOT EXISTS api_keys (
    id         BLOB    NOT NULL PRIMARY KEY,
    tenant_id  BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    device_id  BLOB    NOT NULL,
    name       TEXT    NOT NULL,
    hash       BLOB    NOT NULL,
    read_only  INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER,
    ended_ms   INTEGER
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS api_keys_account ON api_keys (tenant_id, account_id, created_ms);
CREATE INDEX IF NOT EXISTS api_keys_tenant ON api_keys (tenant_id, created_ms);
