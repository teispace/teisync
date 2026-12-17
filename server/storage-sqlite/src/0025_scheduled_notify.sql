-- Notifications an account armed to go out later (dead-man alerts): due at a set time, or after a silence that each
-- extend restarts. Firing one deletes it and queues a notify job in the same transaction.
CREATE TABLE IF NOT EXISTS scheduled_notify (
    tenant_id  BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    name       TEXT    NOT NULL,
    space_id   BLOB    NOT NULL,
    due_ms     INTEGER NOT NULL,
    silence_ms INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    payload    BLOB    NOT NULL,
    PRIMARY KEY (tenant_id, account_id, name)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS scheduled_notify_due ON scheduled_notify (due_ms);
CREATE INDEX IF NOT EXISTS scheduled_notify_space ON scheduled_notify (tenant_id, space_id);
