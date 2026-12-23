-- Support access (#191): an operator's request to act for a user, which the user approves or denies on a device,
-- and the access it leads to. Tokens are stored only as SHA-256: the request token the app's backend exchanges and
-- the access token last issued. state: 0 pending, 1 approved, 2 denied, 3 revoked.
CREATE TABLE IF NOT EXISTS support_requests (
    id           BINARY(16)    NOT NULL PRIMARY KEY,
    tenant_id    VARBINARY(16) NOT NULL,
    account_id   VARBINARY(16) NOT NULL,
    device_id    VARBINARY(16) NOT NULL,
    operator     VARCHAR(255)  NOT NULL,
    reason       VARCHAR(1024) NOT NULL,
    read_only    BOOLEAN       NOT NULL,
    ttl_ms       BIGINT        NOT NULL,
    created_ms   BIGINT        NOT NULL,
    expires_ms   BIGINT        NOT NULL,
    state        SMALLINT      NOT NULL,
    decided_ms   BIGINT        NULL,
    ends_ms      BIGINT        NULL,
    request_hash BINARY(32)    NOT NULL,
    token_hash   BINARY(32)    NULL,
    used_ms      BIGINT        NULL,
    KEY support_requests_account (tenant_id, account_id, created_ms),
    KEY support_requests_tenant (tenant_id, created_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
