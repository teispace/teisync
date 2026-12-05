-- Series (design §9b): the changes that hold only chunks of one series, indexed so deleting the series drops them
-- from the log, and the series deleted so far, whose later chunks are refused.
CREATE TABLE IF NOT EXISTS series (
    tenant_id  BLOB    NOT NULL,
    space_id   BLOB    NOT NULL,
    coll       INTEGER NOT NULL,
    parent     BLOB    NOT NULL,
    seq        INTEGER NOT NULL,
    change_seq INTEGER NOT NULL,
    bytes      INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, parent, seq, change_seq)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS series_by_change ON series (tenant_id, space_id, change_seq);
CREATE TABLE IF NOT EXISTS series_deleted (
    tenant_id BLOB    NOT NULL,
    space_id  BLOB    NOT NULL,
    coll      INTEGER NOT NULL,
    parent    BLOB    NOT NULL,
    seq       INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, parent)
) WITHOUT ROWID;
