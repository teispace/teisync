-- teisync server storage, version 1. tenant_id leads every key (design §2, frozen).
-- Times are Unix milliseconds passed in by the server; nothing reads the database clock.

CREATE TABLE meta (
    key   text PRIMARY KEY,
    value bytea NOT NULL
);

CREATE TABLE spaces (
    tenant_id bytea    NOT NULL,
    space_id  bytea    NOT NULL,
    kind      text     NOT NULL,
    mode      smallint NOT NULL,
    status    smallint NOT NULL,
    parent    bytea,
    seq       bigint   NOT NULL DEFAULT 0,  -- head: last assigned seq; the row lock orders commits
    floor     bigint   NOT NULL DEFAULT 1,  -- lowest seq still kept
    created   bigint   NOT NULL,
    PRIMARY KEY (tenant_id, space_id)
);

-- TODO(partitioning): monthly range partitions on `changes` for cheap retention by DETACH/DROP (research note
-- storage-server-platforms §1.3). Every unique key then has to carry the partition column, so the change_id
-- uniqueness moves to `dedupe` alone. Ciphertext doesn't compress: consider `ALTER COLUMN body SET STORAGE EXTERNAL`.
CREATE TABLE changes (
    tenant_id  bytea  NOT NULL,
    space_id   bytea  NOT NULL,
    seq        bigint NOT NULL,
    change_id  bytea  NOT NULL,
    device_id  bytea  NOT NULL,
    device_seq bigint NOT NULL,
    hlc        bigint NOT NULL,
    body       bytea  NOT NULL,
    PRIMARY KEY (tenant_id, space_id, seq),
    UNIQUE (tenant_id, space_id, change_id)
);

-- What happened to every change id: accepted at `seq`, or refused with a code (`seq` is then the head at the time,
-- so prune drops both kinds below the floor).
CREATE TABLE dedupe (
    tenant_id  bytea  NOT NULL,
    space_id   bytea  NOT NULL,
    change_id  bytea  NOT NULL,
    device_id  bytea  NOT NULL,
    device_seq bigint NOT NULL,
    seq        bigint NOT NULL,
    rejected   text,
    PRIMARY KEY (tenant_id, space_id, change_id)
);
CREATE INDEX dedupe_by_seq ON dedupe (tenant_id, space_id, seq);

CREATE TABLE device_seqs (
    tenant_id bytea  NOT NULL,
    space_id  bytea  NOT NULL,
    device_id bytea  NOT NULL,
    last_seq  bigint NOT NULL,
    PRIMARY KEY (tenant_id, space_id, device_id)
);

CREATE TABLE members (
    tenant_id  bytea    NOT NULL,
    space_id   bytea    NOT NULL,
    account_id bytea    NOT NULL,
    role       integer  NOT NULL,
    state      smallint NOT NULL,
    PRIMARY KEY (tenant_id, space_id, account_id)
);

-- Materialised records of readable and server spaces, as opaque bytes.
CREATE TABLE records (
    tenant_id bytea   NOT NULL,
    space_id  bytea   NOT NULL,
    coll      bigint  NOT NULL,
    rec       bytea   NOT NULL,
    seq       bigint  NOT NULL,
    deleted   boolean NOT NULL,
    body      bytea   NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, rec)
);

-- Feeds to the app's backend, webhooks and workers. Ids are gap-tolerant and may commit out of order.
CREATE TABLE outbox (
    id        bigserial PRIMARY KEY,
    feed      text   NOT NULL,
    tenant_id bytea  NOT NULL,
    space_id  bytea  NOT NULL,
    seq       bigint NOT NULL,
    payload   bytea  NOT NULL
);
CREATE INDEX outbox_by_feed ON outbox (feed, id);
