-- Trash expiry (design §6.5): the records the retention pass removed from Trash, whose later writes are refused.
CREATE TABLE IF NOT EXISTS records_expired (
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    coll      BIGINT        NOT NULL,
    rec       VARBINARY(16) NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, rec)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
