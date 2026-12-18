-- A prune keeps the change each latest kv key keeps (design §6.5): it finds them by seq.
CREATE INDEX IF NOT EXISTS kv_latest_by_change ON kv_latest (tenant_id, space_id, change_seq);
