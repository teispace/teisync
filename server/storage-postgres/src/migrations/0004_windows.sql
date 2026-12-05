-- Windows (design §6.4): lists of records the app's backend publishes per stream and key.
CREATE TABLE windows (
    tenant_id  bytea   NOT NULL,
    stream     text    NOT NULL,
    key        text    NOT NULL,
    space_id   bytea   NOT NULL,
    version    bigint  NOT NULL,
    ids        bytea   NOT NULL,
    updated_ms bigint  NOT NULL,
    PRIMARY KEY (tenant_id, stream, key)
);
