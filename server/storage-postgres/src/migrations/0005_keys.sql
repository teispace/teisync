-- Key delivery for private spaces (design §7.3). Idempotent, so it is safe however it ends up numbered.
-- An account's card: its box key, signed by the identity pinned in account_identities.
CREATE TABLE IF NOT EXISTS account_cards (
    tenant_id  bytea NOT NULL,
    account_id bytea NOT NULL,
    card       bytea NOT NULL,
    PRIMARY KEY (tenant_id, account_id)
);
CREATE INDEX IF NOT EXISTS account_identities_by_identity ON account_identities (tenant_id, identity);
-- Each space's key log: membership entries, device certificates and wrapped epoch keys, with their own seq.
-- `recipient` is set for a key wrapped to one account, which alone receives it.
CREATE TABLE IF NOT EXISTS key_events (
    tenant_id    bytea    NOT NULL,
    space_id     bytea    NOT NULL,
    seq          bigint   NOT NULL,
    kind         smallint NOT NULL,
    member_index bigint,
    recipient    bytea,
    sender       bytea    NOT NULL,
    epoch        bigint   NOT NULL,
    payload      bytea    NOT NULL,
    created_ms   bigint   NOT NULL,
    PRIMARY KEY (tenant_id, space_id, seq),
    UNIQUE (tenant_id, space_id, member_index)
);
