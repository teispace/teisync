-- The account feed (design §6.3): when a space last moved (a commit, a status change) and when a membership last
-- changed, in the database's clock (Unix ms), so a handshake lists only what changed since the device's cursor.
ALTER TABLE spaces ADD COLUMN changed_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE members ADD COLUMN changed_ms BIGINT NOT NULL DEFAULT 0;
