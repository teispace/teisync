-- Recovery contacts (design §7.4): a new device of an account (`account_id`, the owner) asks one of its contacts
-- for a share, through the steps of a device link, each written once. Rows lapse after minutes.
CREATE TABLE IF NOT EXISTS contact_asks (
    tenant_id  BLOB    NOT NULL,
    link_id    BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    contact_id BLOB    NOT NULL,
    public     BLOB    NOT NULL,
    commitment BLOB    NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    challenge  BLOB,
    reveal     BLOB,
    answer     BLOB,
    PRIMARY KEY (tenant_id, link_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS contact_asks_by_owner ON contact_asks (tenant_id, account_id);
CREATE INDEX IF NOT EXISTS contact_asks_by_contact ON contact_asks (tenant_id, contact_id);
