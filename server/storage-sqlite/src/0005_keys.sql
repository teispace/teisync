-- Key delivery for private spaces (design §7.3). Idempotent, so it is safe however it ends up numbered.
-- An account's card: its box key, signed by the identity pinned in account_identities.
CREATE TABLE IF NOT EXISTS account_cards (
    tenant_id  BLOB NOT NULL,
    account_id BLOB NOT NULL,
    card       BLOB NOT NULL,
    PRIMARY KEY (tenant_id, account_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS account_identities_by_identity ON account_identities (tenant_id, identity);
-- Each space's key log: membership entries, device certificates and wrapped epoch keys, with their own seq.
-- `recipient` is set for a key wrapped to one account, which alone receives it.
CREATE TABLE IF NOT EXISTS key_events (
    tenant_id    BLOB    NOT NULL,
    space_id     BLOB    NOT NULL,
    seq          INTEGER NOT NULL,
    kind         INTEGER NOT NULL,
    member_index INTEGER,
    recipient    BLOB,
    sender       BLOB    NOT NULL,
    epoch        INTEGER NOT NULL,
    payload      BLOB    NOT NULL,
    created_ms   INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, space_id, seq),
    UNIQUE (tenant_id, space_id, member_index)
) WITHOUT ROWID;
