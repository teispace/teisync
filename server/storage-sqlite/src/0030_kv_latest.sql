-- kv collections that keep only their latest entries (design §5): per key (collection and a 16-byte digest), the
-- change kept, by the highest stamp (hlc, device). A commit drops the others from the log; lapses_ms is when the
-- entry lapses (0: never), and kv_expire drops the change then.
CREATE TABLE IF NOT EXISTS kv_latest (
    tenant_id  BLOB    NOT NULL,
    space_id   BLOB    NOT NULL,
    coll       INTEGER NOT NULL,
    kv_key     BLOB    NOT NULL,
    change_seq INTEGER NOT NULL,
    hlc        INTEGER NOT NULL,
    device_id  BLOB    NOT NULL,
    bytes      INTEGER NOT NULL,
    lapses_ms  INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, kv_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS kv_latest_by_lapse ON kv_latest (tenant_id, space_id, lapses_ms);
-- A change that lost to a key's kept one but was its commit's last stays while it is the head; it is dropped once a
-- later change follows.
CREATE TABLE IF NOT EXISTS kv_stale (
    tenant_id  BLOB    NOT NULL,
    space_id   BLOB    NOT NULL,
    change_seq INTEGER NOT NULL,
    bytes      INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, space_id, change_seq)
) WITHOUT ROWID;
