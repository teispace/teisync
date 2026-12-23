-- The account feed (design §6.3): when a space last moved (a commit, a status or parent change, a key append) and
-- when a membership last changed, in the database's clock (Unix ms), so a handshake lists only what moved since the
-- device's cursor. Rows from before are 0: a device's first cursor is newer. members_by_account (0001) serves it.
ALTER TABLE spaces ADD COLUMN changed_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE members ADD COLUMN changed_ms BIGINT NOT NULL DEFAULT 0;
