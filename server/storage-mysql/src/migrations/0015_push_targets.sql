-- Where push notifications reach a device: one row per platform token it registered. Removed with the device.
CREATE TABLE IF NOT EXISTS push_targets (
    tenant_id  VARBINARY(16)  NOT NULL,
    account_id VARBINARY(16)  NOT NULL,
    device_id  BINARY(16)     NOT NULL,
    target_id  VARCHAR(64)    NOT NULL,
    platform   VARCHAR(16)    NOT NULL,
    token      TEXT           NOT NULL,
    topic      VARCHAR(256),
    kind       VARCHAR(16)    NOT NULL,
    updated_ms BIGINT         NOT NULL,
    PRIMARY KEY (tenant_id, account_id, device_id, target_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
