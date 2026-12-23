-- Account limits (design §8.3): caps summed across the spaces that count toward an account.
-- The account a space counts toward. Spaces with exactly one active admin of their own count toward it; the rest
-- count toward none until the app's backend names one.
ALTER TABLE spaces ADD COLUMN account_id VARBINARY(16);
UPDATE spaces s JOIN (
    SELECT tenant_id, space_id, MIN(account_id) AS account_id FROM members
    WHERE role = 1 AND state = 1 GROUP BY tenant_id, space_id HAVING COUNT(*) = 1
) a ON a.tenant_id = s.tenant_id AND a.space_id = s.space_id
SET s.account_id = a.account_id;
CREATE INDEX spaces_by_account ON spaces (tenant_id, account_id);
-- The limits the app's backend set on an account: item -1 the bytes of changes, -2 the spaces, any other item a
-- collection id and the most live records.
CREATE TABLE IF NOT EXISTS account_limits (
    tenant_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    item       BIGINT        NOT NULL,
    cap        BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, account_id, item)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- What the account's spaces hold together, by the same items: kept in the transaction that changes a space's own
-- counters. The bytes row is the account's lock: every write to its totals takes it first.
CREATE TABLE IF NOT EXISTS account_usage (
    tenant_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    item       BIGINT        NOT NULL,
    used       BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, account_id, item)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
INSERT INTO account_usage (tenant_id, account_id, item, used)
SELECT tenant_id, account_id, -1, CAST(SUM(bytes) AS SIGNED) FROM spaces WHERE account_id IS NOT NULL
GROUP BY tenant_id, account_id;
INSERT INTO account_usage (tenant_id, account_id, item, used)
SELECT tenant_id, account_id, -2, COUNT(*) FROM spaces WHERE account_id IS NOT NULL GROUP BY tenant_id, account_id;
INSERT INTO account_usage (tenant_id, account_id, item, used)
SELECT s.tenant_id, s.account_id, r.coll, COUNT(*) FROM spaces s
JOIN records r ON r.tenant_id = s.tenant_id AND r.space_id = s.space_id AND NOT r.deleted
WHERE s.account_id IS NOT NULL GROUP BY s.tenant_id, s.account_id, r.coll;
