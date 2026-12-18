-- The external membership feed (design §14.1 G9): the last event applied of each stream (a source and a space), so
-- events apply once and in order.
CREATE TABLE membership_feeds (
    tenant_id bytea NOT NULL,
    space_id  bytea NOT NULL,
    source    text NOT NULL,
    seq       BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, space_id, source)
);
