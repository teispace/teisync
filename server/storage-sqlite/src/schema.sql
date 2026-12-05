-- teisync server storage, SQLite dialect, version 1. Same tables as Postgres; tenant_id leads every key.
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS spaces (
    tenant_id BLOB    NOT NULL,
    space_id  BLOB    NOT NULL,
    kind      TEXT    NOT NULL,
    mode      INTEGER NOT NULL,
    status    INTEGER NOT NULL,
    parent    BLOB,
    seq       INTEGER NOT NULL DEFAULT 0,
    floor     INTEGER NOT NULL DEFAULT 1,
    created   INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, space_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS changes (
    tenant_id  BLOB    NOT NULL,
    space_id   BLOB    NOT NULL,
    seq        INTEGER NOT NULL,
    change_id  BLOB    NOT NULL,
    device_id  BLOB    NOT NULL,
    device_seq INTEGER NOT NULL,
    hlc        INTEGER NOT NULL,
    body       BLOB    NOT NULL,
    PRIMARY KEY (tenant_id, space_id, seq),
    UNIQUE (tenant_id, space_id, change_id)
) WITHOUT ROWID;

-- What happened to every change id (accepted at a seq, or refused with a code). `seq` is the head at the time for
-- refusals, so prune can drop both kinds below the floor.
CREATE TABLE IF NOT EXISTS dedupe (
    tenant_id  BLOB    NOT NULL,
    space_id   BLOB    NOT NULL,
    change_id  BLOB    NOT NULL,
    device_id  BLOB    NOT NULL,
    device_seq INTEGER NOT NULL,
    seq        INTEGER NOT NULL,
    rejected   TEXT,
    PRIMARY KEY (tenant_id, space_id, change_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS dedupe_by_seq ON dedupe (tenant_id, space_id, seq);

CREATE TABLE IF NOT EXISTS device_seqs (
    tenant_id BLOB    NOT NULL,
    space_id  BLOB    NOT NULL,
    device_id BLOB    NOT NULL,
    last_seq  INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, space_id, device_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS members (
    tenant_id  BLOB    NOT NULL,
    space_id   BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    role       INTEGER NOT NULL,
    state      INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, space_id, account_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS records (
    tenant_id BLOB    NOT NULL,
    space_id  BLOB    NOT NULL,
    coll      INTEGER NOT NULL,
    rec       BLOB    NOT NULL,
    seq       INTEGER NOT NULL,
    deleted   INTEGER NOT NULL,
    body      BLOB    NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, rec)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS outbox (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    feed      TEXT    NOT NULL,
    tenant_id BLOB    NOT NULL,
    space_id  BLOB    NOT NULL,
    seq       INTEGER NOT NULL,
    payload   BLOB    NOT NULL
);
CREATE INDEX IF NOT EXISTS outbox_by_feed ON outbox (feed, id);
