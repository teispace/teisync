-- The external membership feed (design §14.1 G9): the last event applied of each stream (a source and a space), so
-- events apply once and in order.
CREATE TABLE membership_feeds (
    tenant_id BLOB NOT NULL,
    space_id  BLOB NOT NULL,
    source    TEXT NOT NULL,
    seq       BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, space_id, source)
);
