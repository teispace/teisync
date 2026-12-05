-- Linking a new device from a trusted one: the relayed steps, each written once. Rows lapse after minutes.
CREATE TABLE IF NOT EXISTS device_links (
    tenant_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    link_id    BINARY(16)    NOT NULL,
    public     BINARY(32)    NOT NULL,
    commitment BINARY(32)    NOT NULL,
    created_ms BIGINT        NOT NULL,
    expires_ms BIGINT        NOT NULL,
    challenge  BINARY(32),
    reveal     BINARY(32),
    answer     BLOB,
    PRIMARY KEY (tenant_id, account_id, link_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
