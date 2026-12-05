-- Files: who committed each hold (account quotas), released holds (garbage collection), the collection schedule
-- and per-account file quotas.
ALTER TABLE blobs ADD COLUMN account_id BLOB;
ALTER TABLE blobs ADD COLUMN released_ms INTEGER;
CREATE INDEX IF NOT EXISTS blobs_by_account ON blobs (tenant_id, account_id);
CREATE TABLE IF NOT EXISTS blob_gc (
    tenant_id BLOB    NOT NULL,
    blob_id   BLOB    NOT NULL,
    due_ms    INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, blob_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS blob_gc_by_due ON blob_gc (due_ms);
CREATE TABLE IF NOT EXISTS account_quotas (
    tenant_id  BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    file_bytes INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, account_id)
) WITHOUT ROWID;
