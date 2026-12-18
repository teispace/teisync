-- kv collections that keep only their latest entries (design §5): per key (collection and a 16-byte digest), the
-- change kept, by the highest stamp (hlc, device). A commit drops the others from the log; lapses_ms is when the
-- entry lapses (0: never), and kv_expire drops the change then.
CREATE TABLE kv_latest (
    tenant_id  bytea  NOT NULL,
    space_id   bytea  NOT NULL,
    coll       bigint NOT NULL,
    kv_key     bytea  NOT NULL,
    change_seq bigint NOT NULL,
    hlc        bigint NOT NULL,
    device_id  bytea  NOT NULL,
    bytes      bigint NOT NULL,
    lapses_ms  bigint NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, kv_key)
);
CREATE INDEX kv_latest_by_lapse ON kv_latest (tenant_id, space_id, lapses_ms) WHERE lapses_ms > 0;
-- A change that lost to a key's kept one but was its commit's last stays while it is the head; it is dropped once a
-- later change follows.
CREATE TABLE kv_stale (
    tenant_id  bytea  NOT NULL,
    space_id   bytea  NOT NULL,
    change_seq bigint NOT NULL,
    bytes      bigint NOT NULL,
    PRIMARY KEY (tenant_id, space_id, change_seq)
);
