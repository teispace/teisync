-- Files: who committed each hold (account quotas), released holds (garbage collection), the collection schedule
-- and per-account file quotas.
ALTER TABLE blobs ADD COLUMN account_id VARBINARY(16) NULL, ADD COLUMN released_ms BIGINT NULL,
    ADD KEY blobs_by_account (tenant_id, account_id);
CREATE TABLE IF NOT EXISTS blob_gc (
    tenant_id VARBINARY(16) NOT NULL,
    blob_id   VARBINARY(16) NOT NULL,
    due_ms    BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, blob_id),
    KEY blob_gc_by_due (due_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS account_quotas (
    tenant_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    file_bytes BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, account_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
