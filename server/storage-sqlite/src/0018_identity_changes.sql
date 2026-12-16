-- Identity changes (design §7.3, "lock everything"): each re-pin of an account's identity, in order, with the
-- statement as the device sent it. `signed` is 1 when the old identity signed the move.
CREATE TABLE IF NOT EXISTS identity_changes (
    tenant_id    BLOB    NOT NULL,
    account_id   BLOB    NOT NULL,
    seq          INTEGER NOT NULL,
    old_identity BLOB    NOT NULL,
    new_identity BLOB    NOT NULL,
    statement    BLOB    NOT NULL,
    signed       INTEGER NOT NULL,
    created_ms   INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, account_id, seq)
) WITHOUT ROWID;
