-- The limits the app's backend set on a space (its plan): item -1 is the bytes of changes it may store, any other
-- item a collection id and the most live records it may hold.
CREATE TABLE IF NOT EXISTS space_limits (
    tenant_id BLOB    NOT NULL,
    space_id  BLOB    NOT NULL,
    item      INTEGER NOT NULL,
    cap       INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, space_id, item)
) WITHOUT ROWID;
