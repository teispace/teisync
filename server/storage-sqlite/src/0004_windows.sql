-- Windows (design §6.4): lists of records the app's backend publishes per stream and key.
CREATE TABLE IF NOT EXISTS windows (
    tenant_id  BLOB    NOT NULL,
    stream     TEXT    NOT NULL,
    key        TEXT    NOT NULL,
    space_id   BLOB    NOT NULL,
    version    INTEGER NOT NULL,
    ids        BLOB    NOT NULL,
    updated_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, stream, key)
) WITHOUT ROWID;
