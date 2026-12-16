-- The account feed (design §6.3): when a space last moved (a commit, a status change) and when a membership last
-- changed, in the database's clock (Unix ms), so a handshake lists only what changed since the device's cursor.
ALTER TABLE spaces ADD COLUMN IF NOT EXISTS changed_ms bigint NOT NULL DEFAULT 0;
ALTER TABLE members ADD COLUMN IF NOT EXISTS changed_ms bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS members_by_account ON members (tenant_id, account_id);
