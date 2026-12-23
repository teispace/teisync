-- Trash expiry (design §6.5): the records the retention pass removed from Trash, whose later writes are refused.
CREATE TABLE IF NOT EXISTS records_expired (
    tenant_id BLOB    NOT NULL,
    space_id  BLOB    NOT NULL,
    coll      INTEGER NOT NULL,
    rec       BLOB    NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, rec)
) WITHOUT ROWID;
