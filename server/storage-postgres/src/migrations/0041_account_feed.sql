-- The account feed (design §6.3): when a space last moved (a commit, a status or parent change, a key append) and
-- when a membership last changed, in the database's clock (Unix ms), so a handshake lists only what moved since the
-- device's cursor. Rows from before are 0: a device's first cursor is newer.
ALTER TABLE spaces ADD COLUMN IF NOT EXISTS changed_ms bigint NOT NULL DEFAULT 0;
ALTER TABLE members ADD COLUMN IF NOT EXISTS changed_ms bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS members_by_account ON members (tenant_id, account_id);
-- Who lost a space that is gone (deleted) or a child that left its parent: rows the account feed can no longer
-- find through members and spaces. Kept for a little longer than a feed cursor lives.
CREATE TABLE IF NOT EXISTS space_departures (
    tenant_id bytea NOT NULL,
    account_id bytea NOT NULL,
    space_id bytea NOT NULL,
    at_ms bigint NOT NULL,
    PRIMARY KEY (tenant_id, account_id, space_id)
);
