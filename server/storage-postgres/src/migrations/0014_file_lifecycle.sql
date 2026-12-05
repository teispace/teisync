-- Files: who committed each hold (account quotas), released holds (garbage collection), the collection schedule
-- and per-account file quotas.
ALTER TABLE blobs ADD COLUMN account_id bytea;
ALTER TABLE blobs ADD COLUMN released_ms bigint;
CREATE INDEX blobs_by_account ON blobs (tenant_id, account_id);
CREATE TABLE blob_gc (
    tenant_id bytea  NOT NULL,
    blob_id   bytea  NOT NULL,
    due_ms    bigint NOT NULL,
    PRIMARY KEY (tenant_id, blob_id)
);
CREATE INDEX blob_gc_by_due ON blob_gc (due_ms);
CREATE TABLE account_quotas (
    tenant_id  bytea  NOT NULL,
    account_id bytea  NOT NULL,
    file_bytes bigint NOT NULL,
    PRIMARY KEY (tenant_id, account_id)
);
