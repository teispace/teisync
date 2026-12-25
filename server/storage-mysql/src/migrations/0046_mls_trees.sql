-- MLS ratchet trees (#186): each a space epoch's tree for joining devices, opaque, up to 24 MiB, far over a key
-- event (LONGBLOB: MEDIUMBLOB stops at 16 MiB). The newest 16 epochs' trees of a space are kept. A put sends the
-- whole tree in one statement, so `max_allowed_packet` must exceed 24 MiB (MySQL 8's default is 64 MiB).
CREATE TABLE IF NOT EXISTS mls_trees (
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    epoch     BIGINT        NOT NULL,
    tree      LONGBLOB      NOT NULL,
    PRIMARY KEY (tenant_id, space_id, epoch)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
