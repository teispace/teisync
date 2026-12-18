-- kv collections that keep only their latest entries (design §5): per key (collection and a 16-byte digest), the
-- change kept, by the highest stamp (hlc, device). A commit drops the others from the log; lapses_ms is when the
-- entry lapses (0: never), and kv_expire drops the change then.
CREATE TABLE IF NOT EXISTS kv_latest (
    tenant_id  VARBINARY(16) NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    coll       BIGINT        NOT NULL,
    kv_key     VARBINARY(16) NOT NULL,
    change_seq BIGINT        NOT NULL,
    hlc        BIGINT        NOT NULL,
    device_id  VARBINARY(16) NOT NULL,
    bytes      BIGINT        NOT NULL,
    lapses_ms  BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, kv_key),
    KEY kv_latest_by_lapse (tenant_id, space_id, lapses_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- A change that lost to a key's kept one but was its commit's last stays while it is the head; it is dropped once a
-- later change follows.
CREATE TABLE IF NOT EXISTS kv_stale (
    tenant_id  VARBINARY(16) NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    change_seq BIGINT        NOT NULL,
    bytes      BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, space_id, change_seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
