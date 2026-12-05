-- Series (design §9b): the changes that hold only chunks of one series, indexed so deleting the series drops them
-- from the log, and the series deleted so far, whose later chunks are refused.
CREATE TABLE IF NOT EXISTS series (
    tenant_id  VARBINARY(16) NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    coll       BIGINT        NOT NULL,
    parent     VARBINARY(16) NOT NULL,
    seq        BIGINT        NOT NULL,
    change_seq BIGINT        NOT NULL,
    bytes      BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, parent, seq, change_seq),
    KEY series_by_change (tenant_id, space_id, change_seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS series_deleted (
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    coll      BIGINT        NOT NULL,
    parent    VARBINARY(16) NOT NULL,
    seq       BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, parent)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
