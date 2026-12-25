-- MLS ratchet trees (#186): each a space epoch's tree for joining devices, opaque, up to 24 MiB, far over a key
-- event. The newest 16 epochs' trees of a space are kept.
CREATE TABLE IF NOT EXISTS mls_trees (
    tenant_id bytea  NOT NULL,
    space_id  bytea  NOT NULL,
    epoch     bigint NOT NULL,
    tree      bytea  NOT NULL,
    PRIMARY KEY (tenant_id, space_id, epoch)
);
