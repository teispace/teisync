-- Server-side field encryption (design §5.1): which field keys were made and destroyed. `wrapped` opens only with
-- the key service, which holds what a destroy removes: a backup of this table can't bring a destroyed key back.
-- Rows are never deleted, so a destroyed key stays destroyed. shredded_ms 0: in use.
CREATE TABLE IF NOT EXISTS field_keys (
    tenant_id   bytea    NOT NULL,
    scope_kind  smallint NOT NULL,
    scope_id    bytea    NOT NULL,
    generation  bigint   NOT NULL,
    wrapped     bytea    NOT NULL,
    created_ms  bigint   NOT NULL,
    shredded_ms bigint   NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, scope_kind, scope_id, generation)
);
