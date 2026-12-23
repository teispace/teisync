-- Search terms of records in readable and server spaces (design §14.2 B6, #185): the ASCII words teisync makes of a
-- collection's searchable fields (teisync_schema::search::server_terms), with a full-text vector the GIN index
-- searches. Written with each commit at its head, or by a build at the record's seq.
CREATE TABLE IF NOT EXISTS record_search (
    tenant_id bytea    NOT NULL,
    space_id  bytea    NOT NULL,
    coll      bigint   NOT NULL,
    rec       bytea    NOT NULL,
    seq       bigint   NOT NULL,
    terms     text     NOT NULL,
    terms_tsv tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig, terms)) STORED,
    PRIMARY KEY (tenant_id, space_id, coll, rec)
);
CREATE INDEX IF NOT EXISTS record_search_terms ON record_search USING gin (terms_tsv);
CREATE INDEX IF NOT EXISTS record_search_by_coll ON record_search (coll);
-- The collections whose search index is built, and from what (teisync_schema::search::server_spec).
CREATE TABLE IF NOT EXISTS search_builds (
    coll     bigint PRIMARY KEY,
    spec     bytea  NOT NULL,
    built_ms bigint NOT NULL
);
