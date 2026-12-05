-- Sync rules (design §6.3): the records each bucket of a rule holds, and the commit that last put each one in or
-- took it out. A device reads a bucket from its position with one range scan of bucket_rows_by_seq.
CREATE TABLE bucket_rows (
    tenant_id bytea   NOT NULL,
    space_id  bytea   NOT NULL,
    bucket    bytea   NOT NULL,
    coll      bigint  NOT NULL,
    rec       bytea   NOT NULL,
    seq       bigint  NOT NULL,
    present   boolean NOT NULL,
    sort      bigint,
    rule      bytea   NOT NULL,
    PRIMARY KEY (tenant_id, space_id, bucket, coll, rec)
);
CREATE INDEX bucket_rows_by_seq ON bucket_rows (tenant_id, space_id, bucket, seq, coll, rec);
CREATE INDEX bucket_rows_by_rule ON bucket_rows (rule);

-- Rules whose buckets were built from the records that existed when they were added.
CREATE TABLE rules_built (
    rule     bytea  PRIMARY KEY,
    built_ms bigint NOT NULL
);
