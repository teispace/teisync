-- Server-side field encryption (design §5.1): which field keys were made and destroyed. `wrapped` opens only with
-- the key service, which holds what a destroy removes: a backup of this table can't bring a destroyed key back.
-- Rows are never deleted, so a destroyed key stays destroyed. shredded_ms 0: in use.
CREATE TABLE IF NOT EXISTS field_keys (
    tenant_id   BLOB    NOT NULL,
    scope_kind  INTEGER NOT NULL,
    scope_id    BLOB    NOT NULL,
    generation  INTEGER NOT NULL,
    wrapped     BLOB    NOT NULL,
    created_ms  INTEGER NOT NULL,
    shredded_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, scope_kind, scope_id, generation)
) WITHOUT ROWID;
