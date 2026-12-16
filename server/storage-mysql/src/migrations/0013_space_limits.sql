-- The limits the app's backend set on a space (its plan): item -1 is the bytes of changes it may store, any other
-- item a collection id and the most live records it may hold.
CREATE TABLE IF NOT EXISTS space_limits (
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    item      BIGINT        NOT NULL,
    cap       BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, space_id, item)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
