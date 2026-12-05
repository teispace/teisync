-- Recovery envelopes (design §7.4): an account's root key sealed under a secret the server never sees, per method.
CREATE TABLE IF NOT EXISTS account_recovery (
    tenant_id  bytea NOT NULL,
    account_id bytea NOT NULL,
    method     text  NOT NULL,
    envelope   bytea NOT NULL,
    PRIMARY KEY (tenant_id, account_id, method)
);
