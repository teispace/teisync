-- Linking a new device from a trusted one: the relayed steps, each written once. Rows lapse after minutes.
CREATE TABLE IF NOT EXISTS device_links (
    tenant_id  BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    link_id    BLOB    NOT NULL,
    public     BLOB    NOT NULL,
    commitment BLOB    NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    challenge  BLOB,
    reveal     BLOB,
    answer     BLOB,
    PRIMARY KEY (tenant_id, account_id, link_id)
) WITHOUT ROWID;
