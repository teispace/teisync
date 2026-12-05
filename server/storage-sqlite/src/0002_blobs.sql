-- Which spaces hold each file (a blob may be in several after a move or share).
CREATE TABLE IF NOT EXISTS blobs (
    tenant_id  BLOB    NOT NULL,
    blob_id    BLOB    NOT NULL,
    space_id   BLOB    NOT NULL,
    size       INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, blob_id, space_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS blobs_by_space ON blobs (tenant_id, space_id);
