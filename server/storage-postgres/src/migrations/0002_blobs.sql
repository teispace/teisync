-- Which spaces hold each file (a blob may be in several after a move or share).
CREATE TABLE blobs (
    tenant_id  bytea  NOT NULL,
    blob_id    bytea  NOT NULL,
    space_id   bytea  NOT NULL,
    size       bigint NOT NULL,
    created_ms bigint NOT NULL,
    PRIMARY KEY (tenant_id, blob_id, space_id)
);
CREATE INDEX blobs_by_space ON blobs (tenant_id, space_id);
