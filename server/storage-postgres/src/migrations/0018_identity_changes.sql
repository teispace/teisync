-- Identity changes (design §7.3, "lock everything"): each re-pin of an account's identity, in order, with the
-- statement as the device sent it. `signed` is true when the old identity signed the move.
CREATE TABLE IF NOT EXISTS identity_changes (
    tenant_id    bytea   NOT NULL,
    account_id   bytea   NOT NULL,
    seq          bigint  NOT NULL,
    old_identity bytea   NOT NULL,
    new_identity bytea   NOT NULL,
    statement    bytea   NOT NULL,
    signed       boolean NOT NULL,
    created_ms   bigint  NOT NULL,
    PRIMARY KEY (tenant_id, account_id, seq)
);
