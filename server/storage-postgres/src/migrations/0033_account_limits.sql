-- Account limits (design §8.3): caps summed across the spaces that count toward an account.
-- The account a space counts toward. Spaces with exactly one active admin of their own count toward it; the rest
-- count toward none until the app's backend names one.
ALTER TABLE spaces ADD COLUMN IF NOT EXISTS account_id bytea;
UPDATE spaces SET account_id = (
    SELECT m.account_id FROM members m
    WHERE m.tenant_id = spaces.tenant_id AND m.space_id = spaces.space_id AND m.role = 1 AND m.state = 1
) WHERE account_id IS NULL AND (
    SELECT COUNT(*) FROM members m
    WHERE m.tenant_id = spaces.tenant_id AND m.space_id = spaces.space_id AND m.role = 1 AND m.state = 1
) = 1;
CREATE INDEX IF NOT EXISTS spaces_by_account ON spaces (tenant_id, account_id);
-- The limits the app's backend set on an account: item -1 the bytes of changes, -2 the spaces, any other item a
-- collection id and the most live records.
CREATE TABLE IF NOT EXISTS account_limits (
    tenant_id  bytea  NOT NULL,
    account_id bytea  NOT NULL,
    item       bigint NOT NULL,
    cap        bigint NOT NULL,
    PRIMARY KEY (tenant_id, account_id, item)
);
-- What the account's spaces hold together, by the same items: kept in the transaction that changes a space's own
-- counters. The bytes row is the account's lock: every write to its totals takes it first.
CREATE TABLE IF NOT EXISTS account_usage (
    tenant_id  bytea  NOT NULL,
    account_id bytea  NOT NULL,
    item       bigint NOT NULL,
    used       bigint NOT NULL,
    PRIMARY KEY (tenant_id, account_id, item)
);
INSERT INTO account_usage (tenant_id, account_id, item, used)
SELECT tenant_id, account_id, -1, SUM(bytes) FROM spaces WHERE account_id IS NOT NULL GROUP BY tenant_id, account_id
UNION ALL
SELECT tenant_id, account_id, -2, COUNT(*) FROM spaces WHERE account_id IS NOT NULL GROUP BY tenant_id, account_id
UNION ALL
SELECT s.tenant_id, s.account_id, r.coll, COUNT(*) FROM spaces s
JOIN records r ON r.tenant_id = s.tenant_id AND r.space_id = s.space_id AND NOT r.deleted
WHERE s.account_id IS NOT NULL GROUP BY s.tenant_id, s.account_id, r.coll
ON CONFLICT DO NOTHING;
