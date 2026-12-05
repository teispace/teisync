-- Server-issued sessions: refresh tokens by the SHA-256 of their random part (the token itself is never stored).
-- A used token stays until it expires, so its reuse is caught and ends the family.
CREATE TABLE IF NOT EXISTS sessions (
    tenant_id  bytea   NOT NULL,
    hash       bytea   NOT NULL,
    family     bytea   NOT NULL,
    account_id bytea   NOT NULL,
    device_id  bytea,
    expires_ms bigint  NOT NULL,
    used       boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, hash)
);
CREATE INDEX IF NOT EXISTS sessions_family ON sessions (tenant_id, family);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions (tenant_id, expires_ms);
