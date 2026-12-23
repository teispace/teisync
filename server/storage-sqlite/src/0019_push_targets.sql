-- Where push notifications reach a device: one row per platform token it registered. Removed with the device.
CREATE TABLE IF NOT EXISTS push_targets (
    tenant_id  BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    device_id  BLOB    NOT NULL,
    target_id  TEXT    NOT NULL,
    platform   TEXT    NOT NULL,
    token      TEXT    NOT NULL,
    topic      TEXT,
    kind       TEXT    NOT NULL,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, account_id, device_id, target_id)
) WITHOUT ROWID;
