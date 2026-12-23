-- API keys for server devices (#191): `tsk_<id>_<secret>`, of which only SHA-256 of the secret is stored. A key signs
-- in as one account's device; ended_ms is when it stops working (revoked now, or later after a rotation's grace).
CREATE TABLE IF NOT EXISTS api_keys (
    id         BINARY(16)    NOT NULL PRIMARY KEY,
    tenant_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    device_id  VARBINARY(16) NOT NULL,
    name       VARCHAR(255)  NOT NULL,
    hash       BINARY(32)    NOT NULL,
    read_only  BOOLEAN       NOT NULL,
    created_ms BIGINT        NOT NULL,
    expires_ms BIGINT        NULL,
    ended_ms   BIGINT        NULL,
    KEY api_keys_account (tenant_id, account_id, created_ms),
    KEY api_keys_tenant (tenant_id, created_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
