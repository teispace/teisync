-- Linking a new device from a trusted one: the relayed steps, each written once. Rows lapse after minutes.
CREATE TABLE IF NOT EXISTS device_links (
    tenant_id  bytea  NOT NULL,
    account_id bytea  NOT NULL,
    link_id    bytea  NOT NULL,
    public     bytea  NOT NULL,
    commitment bytea  NOT NULL,
    created_ms bigint NOT NULL,
    expires_ms bigint NOT NULL,
    challenge  bytea,
    reveal     bytea,
    answer     bytea,
    PRIMARY KEY (tenant_id, account_id, link_id)
);
