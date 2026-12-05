-- The event outbox (design §8.4): one row per event per feed, written in the transaction of the write it reports.
-- The old outbox table was never written; it is replaced.
DROP TABLE IF EXISTS outbox;

CREATE TABLE outbox (
    id         BIGINT        NOT NULL AUTO_INCREMENT PRIMARY KEY,
    feed       VARCHAR(255)  NOT NULL,
    tenant_id  VARBINARY(16) NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    seq        BIGINT        NOT NULL,
    created_ms BIGINT        NOT NULL,
    state      SMALLINT      NOT NULL DEFAULT 0,
    attempts   INT           NOT NULL DEFAULT 0,
    next_ms    BIGINT        NOT NULL,
    done_ms    BIGINT        NULL,
    last_error VARCHAR(1024) NULL,
    payload    LONGBLOB      NOT NULL,
    KEY outbox_due (feed, state, id),
    KEY outbox_by_space (tenant_id, space_id, feed, state, id),
    KEY outbox_done (feed, state, done_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS event_feeds (
    feed       VARCHAR(255) NOT NULL PRIMARY KEY,
    spec       MEDIUMTEXT   NOT NULL,
    updated_ms BIGINT       NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
