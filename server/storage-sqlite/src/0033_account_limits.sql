-- Account limits (design §8.3): caps summed across the spaces that count toward an account.
-- The account a space counts toward. Spaces with exactly one active admin of their own count toward it; the rest
-- count toward none until the app's backend names one.
ALTER TABLE spaces ADD COLUMN account_id BLOB;
UPDATE spaces SET account_id = (
    SELECT m.account_id FROM members m
    WHERE m.tenant_id = spaces.tenant_id AND m.space_id = spaces.space_id AND m.role = 1 AND m.state = 1
) WHERE (
    SELECT COUNT(*) FROM members m
    WHERE m.tenant_id = spaces.tenant_id AND m.space_id = spaces.space_id AND m.role = 1 AND m.state = 1
) = 1;
CREATE INDEX IF NOT EXISTS spaces_by_account ON spaces (tenant_id, account_id);
-- The limits the app's backend set on an account: item -1 the bytes of changes, -2 the spaces, any other item a
-- collection id and the most live records.
CREATE TABLE IF NOT EXISTS account_limits (
    tenant_id  BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    item       INTEGER NOT NULL,
    cap        INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, account_id, item)
) WITHOUT ROWID;
-- What the account's spaces hold together, by the same items: kept in the transaction that changes a space's own
-- counters.
CREATE TABLE IF NOT EXISTS account_usage (
    tenant_id  BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    item       INTEGER NOT NULL,
    used       INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, account_id, item)
) WITHOUT ROWID;
INSERT INTO account_usage (tenant_id, account_id, item, used)
SELECT tenant_id, account_id, -1, SUM(bytes) FROM spaces WHERE account_id IS NOT NULL GROUP BY tenant_id, account_id;
INSERT INTO account_usage (tenant_id, account_id, item, used)
SELECT tenant_id, account_id, -2, COUNT(*) FROM spaces WHERE account_id IS NOT NULL GROUP BY tenant_id, account_id;
INSERT INTO account_usage (tenant_id, account_id, item, used)
SELECT s.tenant_id, s.account_id, r.coll, COUNT(*) FROM spaces s
JOIN records r ON r.tenant_id = s.tenant_id AND r.space_id = s.space_id AND NOT r.deleted
WHERE s.account_id IS NOT NULL GROUP BY s.tenant_id, s.account_id, r.coll;
