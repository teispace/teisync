-- Where push notifications reach a device: one row per platform token it registered. Removed with the device.
CREATE TABLE IF NOT EXISTS push_targets (
    tenant_id  bytea  NOT NULL,
    account_id bytea  NOT NULL,
    device_id  bytea  NOT NULL,
    target_id  text   NOT NULL,
    platform   text   NOT NULL,
    token      text   NOT NULL,
    topic      text,
    kind       text   NOT NULL,
    updated_ms bigint NOT NULL,
    PRIMARY KEY (tenant_id, account_id, device_id, target_id)
);
