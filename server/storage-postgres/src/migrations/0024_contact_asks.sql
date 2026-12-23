-- Recovery contacts (design §7.4): a new device of an account (`account_id`, the owner) asks one of its contacts
-- for a share, through the steps of a device link, each written once. Rows lapse after minutes.
CREATE TABLE IF NOT EXISTS contact_asks (
    tenant_id  bytea  NOT NULL,
    link_id    bytea  NOT NULL,
    account_id bytea  NOT NULL,
    contact_id bytea  NOT NULL,
    public     bytea  NOT NULL,
    commitment bytea  NOT NULL,
    created_ms bigint NOT NULL,
    expires_ms bigint NOT NULL,
    challenge  bytea,
    reveal     bytea,
    answer     bytea,
    PRIMARY KEY (tenant_id, link_id)
);
CREATE INDEX contact_asks_by_owner ON contact_asks (tenant_id, account_id);
CREATE INDEX contact_asks_by_contact ON contact_asks (tenant_id, contact_id);
