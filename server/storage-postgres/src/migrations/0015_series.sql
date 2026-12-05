-- Series (design §9b): the changes that hold only chunks of one series, indexed so deleting the series drops them
-- from the log, and the series deleted so far, whose later chunks are refused.
CREATE TABLE series (
    tenant_id  bytea  NOT NULL,
    space_id   bytea  NOT NULL,
    coll       bigint NOT NULL,
    parent     bytea  NOT NULL,
    seq        bigint NOT NULL,
    change_seq bigint NOT NULL,
    bytes      bigint NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, parent, seq, change_seq)
);
CREATE INDEX series_by_change ON series (tenant_id, space_id, change_seq);
CREATE TABLE series_deleted (
    tenant_id bytea  NOT NULL,
    space_id  bytea  NOT NULL,
    coll      bigint NOT NULL,
    parent    bytea  NOT NULL,
    seq       bigint NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, parent)
);
