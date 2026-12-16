-- Identity changes (design §7.3, "lock everything"): each re-pin of an account's identity, in order, with the
-- statement as the device sent it. `signed` is 1 when the old identity signed the move.
CREATE TABLE IF NOT EXISTS identity_changes (
    tenant_id    VARBINARY(16) NOT NULL,
    account_id   VARBINARY(16) NOT NULL,
    seq          BIGINT        NOT NULL,
    old_identity VARBINARY(32) NOT NULL,
    new_identity VARBINARY(32) NOT NULL,
    statement    MEDIUMBLOB    NOT NULL,
    signed       TINYINT(1)    NOT NULL,
    created_ms   BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, account_id, seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
