-- The event outbox (design §8.4): one row per event per feed, written in the transaction of the write it reports.
-- The old outbox table was never written; it is replaced.
DROP TABLE IF EXISTS outbox;

CREATE TABLE outbox (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    feed       TEXT    NOT NULL,
    tenant_id  BLOB    NOT NULL,
    space_id   BLOB    NOT NULL,
    seq        INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    state      INTEGER NOT NULL DEFAULT 0,  -- 0 pending, 1 delivered, 2 dead
    attempts   INTEGER NOT NULL DEFAULT 0,
    next_ms    INTEGER NOT NULL,             -- due from (a retry's time, or a lease's end)
    done_ms    INTEGER,                      -- delivered or given up at
    last_error TEXT,
    payload    BLOB    NOT NULL
);
-- Leases scan a feed's pending events in order; a space's earlier pending event blocks its later ones.
CREATE INDEX outbox_due ON outbox (feed, state, id);
CREATE INDEX outbox_by_space ON outbox (tenant_id, space_id, feed, state, id);
CREATE INDEX outbox_done ON outbox (feed, state, done_ms);

CREATE TABLE event_feeds (
    feed       TEXT    PRIMARY KEY,
    spec       TEXT    NOT NULL,
    updated_ms INTEGER NOT NULL
);
