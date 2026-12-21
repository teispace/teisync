-- Support access (#191): an operator's request to act for a user, which the user approves or denies on a device,
-- and the access it leads to. Tokens are stored only as SHA-256: the request token the app's backend exchanges and
-- the access token last issued. state: 0 pending, 1 approved, 2 denied, 3 revoked.
CREATE TABLE IF NOT EXISTS support_requests (
    id           BLOB    NOT NULL PRIMARY KEY,
    tenant_id    BLOB    NOT NULL,
    account_id   BLOB    NOT NULL,
    device_id    BLOB    NOT NULL,
    operator     TEXT    NOT NULL,
    reason       TEXT    NOT NULL,
    read_only    INTEGER NOT NULL,
    ttl_ms       INTEGER NOT NULL,
    created_ms   INTEGER NOT NULL,
    expires_ms   INTEGER NOT NULL,
    state        INTEGER NOT NULL,
    decided_ms   INTEGER,
    ends_ms      INTEGER,
    request_hash BLOB    NOT NULL,
    token_hash   BLOB,
    used_ms      INTEGER
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS support_requests_account ON support_requests (tenant_id, account_id, created_ms);
CREATE INDEX IF NOT EXISTS support_requests_tenant ON support_requests (tenant_id, created_ms);
