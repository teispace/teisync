-- Recovery envelopes (design §7.4): an account's root key sealed under a secret the server never sees, per method.
CREATE TABLE IF NOT EXISTS account_recovery (
    tenant_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    method     VARCHAR(32)   NOT NULL,
    envelope   BLOB          NOT NULL,
    PRIMARY KEY (tenant_id, account_id, method)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
