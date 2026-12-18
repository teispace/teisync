-- The external membership feed (design §14.1 G9): the last event applied of each stream (a source and a space), so
-- events apply once and in order.
CREATE TABLE membership_feeds (
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    source    VARCHAR(255) NOT NULL,
    seq       BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, space_id, source)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
