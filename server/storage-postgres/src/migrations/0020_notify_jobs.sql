-- Notifications waiting for the notify worker: leased by due time, retried with what is left, deleted once sent.
CREATE TABLE IF NOT EXISTS notify_jobs (
    job_id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  bytea  NOT NULL,
    created_ms bigint NOT NULL,
    due_ms     bigint NOT NULL,
    attempts   integer NOT NULL DEFAULT 0,
    payload    bytea  NOT NULL
);
CREATE INDEX IF NOT EXISTS notify_jobs_due ON notify_jobs (due_ms, job_id);
