-- The event outbox (design §8.4): one row per event per feed, written in the transaction of the write it reports.
-- The old outbox table was never written; it is replaced.
DROP TABLE IF EXISTS outbox;

CREATE TABLE outbox (
    id         bigserial PRIMARY KEY,
    feed       text     NOT NULL,
    tenant_id  bytea    NOT NULL,
    space_id   bytea    NOT NULL,
    seq        bigint   NOT NULL,
    created_ms bigint   NOT NULL,
    state      smallint NOT NULL DEFAULT 0,  -- 0 pending, 1 delivered, 2 dead
    attempts   integer  NOT NULL DEFAULT 0,
    next_ms    bigint   NOT NULL,            -- due from (a retry's time, or a lease's end)
    done_ms    bigint,                       -- delivered or given up at
    last_error text,
    payload    bytea    NOT NULL
);
-- Leases scan a feed's pending events in order; a space's earlier pending event blocks its later ones.
CREATE INDEX outbox_due ON outbox (feed, state, id);
CREATE INDEX outbox_by_space ON outbox (tenant_id, space_id, feed, state, id);
CREATE INDEX outbox_done ON outbox (feed, state, done_ms);

CREATE TABLE event_feeds (
    feed       text   PRIMARY KEY,
    spec       text   NOT NULL,
    updated_ms bigint NOT NULL
);
