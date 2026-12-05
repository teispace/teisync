-- Server-issued sessions: refresh tokens by the SHA-256 of their random part (the token itself is never stored).
-- A used token stays until it expires, so its reuse is caught and ends the family.
CREATE TABLE IF NOT EXISTS sessions (
    tenant_id  BLOB    NOT NULL,
    hash       BLOB    NOT NULL,
    family     BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    device_id  BLOB,
    expires_ms INTEGER NOT NULL,
    used       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, hash)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sessions_family ON sessions (tenant_id, family);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions (tenant_id, expires_ms);
