-- Recovery envelopes (design §7.4): an account's root key sealed under a secret the server never sees, per method.
CREATE TABLE IF NOT EXISTS account_recovery (
    tenant_id  BLOB NOT NULL,
    account_id BLOB NOT NULL,
    method     TEXT NOT NULL,
    envelope   BLOB NOT NULL,
    PRIMARY KEY (tenant_id, account_id, method)
) WITHOUT ROWID;
