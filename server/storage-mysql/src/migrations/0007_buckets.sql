-- Sync rules (design §6.3): the records each bucket of a rule holds, and the commit that last put each one in or
-- took it out. A device reads a bucket from its position with one range scan of bucket_rows_by_seq.
CREATE TABLE IF NOT EXISTS bucket_rows (
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    bucket    VARBINARY(16) NOT NULL,
    coll      BIGINT        NOT NULL,
    rec       VARBINARY(16) NOT NULL,
    seq       BIGINT        NOT NULL,
    present   BOOLEAN       NOT NULL,
    sort      BIGINT,
    rule      VARBINARY(16) NOT NULL,
    PRIMARY KEY (tenant_id, space_id, bucket, coll, rec),
    KEY bucket_rows_by_seq (tenant_id, space_id, bucket, seq, coll, rec),
    KEY bucket_rows_by_rule (rule)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Rules whose buckets were built from the records that existed when they were added.
CREATE TABLE IF NOT EXISTS rules_built (
    rule     VARBINARY(16) NOT NULL,
    built_ms BIGINT        NOT NULL,
    PRIMARY KEY (rule)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
