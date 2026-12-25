-- MLS ratchet trees (#186): each a space epoch's tree for joining devices, opaque, up to 24 MiB, far over a key
-- event. The newest 16 epochs' trees of a space are kept. A rowid table: its rows are large.
CREATE TABLE IF NOT EXISTS mls_trees (
    tenant_id BLOB    NOT NULL,
    space_id  BLOB    NOT NULL,
    epoch     INTEGER NOT NULL,
    tree      BLOB    NOT NULL,
    PRIMARY KEY (tenant_id, space_id, epoch)
);
