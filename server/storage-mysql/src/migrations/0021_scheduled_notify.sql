-- Notifications an account armed to go out later (dead-man alerts): due at a set time, or after a silence that each
-- extend restarts. Firing one deletes it and queues a notify job in the same transaction.
CREATE TABLE IF NOT EXISTS scheduled_notify (
    tenant_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    name       VARCHAR(64)   NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    due_ms     BIGINT        NOT NULL,
    silence_ms BIGINT        NOT NULL,
    generation BIGINT        NOT NULL,
    created_ms BIGINT        NOT NULL,
    payload    MEDIUMBLOB    NOT NULL,
    PRIMARY KEY (tenant_id, account_id, name),
    KEY scheduled_notify_due (due_ms),
    KEY scheduled_notify_space (tenant_id, space_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
