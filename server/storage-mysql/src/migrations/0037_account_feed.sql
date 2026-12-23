-- The account feed (design §6.3): when a space last moved (a commit, a status or parent change, a key append) and
-- when a membership last changed, in the database's clock (Unix ms), so a handshake lists only what moved since the
-- device's cursor. Rows from before are 0: a device's first cursor is newer. members_by_account (0001) serves it.
ALTER TABLE spaces ADD COLUMN changed_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE members ADD COLUMN changed_ms BIGINT NOT NULL DEFAULT 0;
-- Who lost a space that is gone (deleted) or a child that left its parent: rows the account feed can no longer
-- find through members and spaces. Kept for a little longer than a feed cursor lives.
CREATE TABLE space_departures (
    tenant_id VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    space_id VARBINARY(16) NOT NULL,
    at_ms BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, account_id, space_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
