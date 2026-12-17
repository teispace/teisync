-- Notifications an account armed to go out later (dead-man alerts): due at a set time, or after a silence that each
-- extend restarts. Firing one deletes it and queues a notify job in the same transaction.
CREATE TABLE IF NOT EXISTS scheduled_notify (
    tenant_id  bytea  NOT NULL,
    account_id bytea  NOT NULL,
    name       text   NOT NULL,
    space_id   bytea  NOT NULL,
    due_ms     bigint NOT NULL,
    silence_ms bigint NOT NULL,
    generation bigint NOT NULL,
    created_ms bigint NOT NULL,
    payload    bytea  NOT NULL,
    PRIMARY KEY (tenant_id, account_id, name)
);
CREATE INDEX IF NOT EXISTS scheduled_notify_due ON scheduled_notify (due_ms);
CREATE INDEX IF NOT EXISTS scheduled_notify_space ON scheduled_notify (tenant_id, space_id);
