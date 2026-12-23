-- Recovery contacts (design §7.4): a new device of an account (`account_id`, the owner) asks one of its contacts
-- for a share, through the steps of a device link, each written once. Rows lapse after minutes.
CREATE TABLE IF NOT EXISTS contact_asks (
    tenant_id  VARBINARY(16) NOT NULL,
    link_id    BINARY(16)    NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    contact_id VARBINARY(16) NOT NULL,
    public     BINARY(32)    NOT NULL,
    commitment BINARY(32)    NOT NULL,
    created_ms BIGINT        NOT NULL,
    expires_ms BIGINT        NOT NULL,
    challenge  BINARY(32),
    reveal     BINARY(32),
    answer     BLOB,
    PRIMARY KEY (tenant_id, link_id),
    KEY contact_asks_by_owner (tenant_id, account_id),
    KEY contact_asks_by_contact (tenant_id, contact_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
