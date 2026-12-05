-- Server-issued sessions: refresh tokens by the SHA-256 of their random part (the token itself is never stored).
-- A used token stays until it expires, so its reuse is caught and ends the family.
CREATE TABLE IF NOT EXISTS sessions (
    tenant_id  VARBINARY(16) NOT NULL,
    hash       BINARY(32)    NOT NULL,
    family     BINARY(16)    NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    device_id  VARBINARY(16),
    expires_ms BIGINT        NOT NULL,
    used       BOOLEAN       NOT NULL DEFAULT FALSE,
    PRIMARY KEY (tenant_id, hash),
    KEY sessions_family (tenant_id, family),
    KEY sessions_expiry (tenant_id, expires_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
