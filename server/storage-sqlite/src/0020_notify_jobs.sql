-- Notifications waiting for the notify worker: leased by due time, retried with what is left, deleted once sent.
CREATE TABLE IF NOT EXISTS notify_jobs (
    job_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id  BLOB    NOT NULL,
    created_ms INTEGER NOT NULL,
    due_ms     INTEGER NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    payload    BLOB    NOT NULL
);
CREATE INDEX IF NOT EXISTS notify_jobs_due ON notify_jobs (due_ms, job_id);
