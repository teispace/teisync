-- Sync rules (design §6.3): the records each bucket of a rule holds, and the commit that last put each one in or
-- took it out. A device reads a bucket from its position with one range scan of bucket_rows_by_seq.
CREATE TABLE IF NOT EXISTS bucket_rows (
    tenant_id BLOB    NOT NULL,
    space_id  BLOB    NOT NULL,
    bucket    BLOB    NOT NULL,
    coll      INTEGER NOT NULL,
    rec       BLOB    NOT NULL,
    seq       INTEGER NOT NULL,
    present   INTEGER NOT NULL,
    sort      INTEGER,
    rule      BLOB    NOT NULL,
    PRIMARY KEY (tenant_id, space_id, bucket, coll, rec)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS bucket_rows_by_seq ON bucket_rows (tenant_id, space_id, bucket, seq, coll, rec);
CREATE INDEX IF NOT EXISTS bucket_rows_by_rule ON bucket_rows (rule);

-- Rules whose buckets were built from the records that existed when they were added.
CREATE TABLE IF NOT EXISTS rules_built (
    rule     BLOB    PRIMARY KEY,
    built_ms INTEGER NOT NULL
) WITHOUT ROWID;
