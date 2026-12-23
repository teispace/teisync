-- Memberships that end (design §14.1 G9): support grants, trip circles. An active member is removed once its
-- expiry passes. And the states asked to join (4) and kept out (5).
ALTER TABLE members ADD COLUMN expires_ms BIGINT;
CREATE INDEX members_by_expiry ON members (expires_ms);
