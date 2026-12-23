-- Trash expiry (design §6.5): the records the retention pass removed from Trash, whose later writes are refused.
CREATE TABLE records_expired (
    tenant_id bytea  NOT NULL,
    space_id  bytea  NOT NULL,
    coll      bigint NOT NULL,
    rec       bytea  NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, rec)
);
