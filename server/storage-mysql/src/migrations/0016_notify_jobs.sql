-- Notifications waiting for the notify worker: leased by due time, retried with what is left, deleted once sent.
CREATE TABLE IF NOT EXISTS notify_jobs (
    job_id     BIGINT        NOT NULL AUTO_INCREMENT PRIMARY KEY,
    tenant_id  VARBINARY(16) NOT NULL,
    created_ms BIGINT        NOT NULL,
    due_ms     BIGINT        NOT NULL,
    attempts   INT           NOT NULL DEFAULT 0,
    payload    MEDIUMBLOB    NOT NULL,
    KEY notify_jobs_due (due_ms, job_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
