-- Support access (#191): an operator's request to act for a user, which the user approves or denies on a device,
-- and the access it leads to. Tokens are stored only as SHA-256: the request token the app's backend exchanges and
-- the access token last issued. state: 0 pending, 1 approved, 2 denied, 3 revoked.
CREATE TABLE IF NOT EXISTS support_requests (
    id           bytea    NOT NULL PRIMARY KEY,
    tenant_id    bytea    NOT NULL,
    account_id   bytea    NOT NULL,
    device_id    bytea    NOT NULL,
    operator     text     NOT NULL,
    reason       text     NOT NULL,
    read_only    boolean  NOT NULL,
    ttl_ms       bigint   NOT NULL,
    created_ms   bigint   NOT NULL,
    expires_ms   bigint   NOT NULL,
    state        smallint NOT NULL,
    decided_ms   bigint,
    ends_ms      bigint,
    request_hash bytea    NOT NULL,
    token_hash   bytea,
    used_ms      bigint
);
CREATE INDEX IF NOT EXISTS support_requests_account ON support_requests (tenant_id, account_id, created_ms);
CREATE INDEX IF NOT EXISTS support_requests_tenant ON support_requests (tenant_id, created_ms);
