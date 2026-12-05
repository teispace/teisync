-- teisync server storage on MySQL 8.0.19 or newer, version 1: the same tables as the Postgres backend.
-- tenant_id leads every key (design §2, frozen). Times are Unix milliseconds passed in by the server.
-- MySQL commits DDL at once, so every statement is idempotent: a migration that stopped half way runs again.

CREATE TABLE IF NOT EXISTS meta (
    `key`   VARCHAR(64)  NOT NULL PRIMARY KEY,
    value   VARBINARY(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS spaces (
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    kind      VARCHAR(255)  NOT NULL,
    mode      SMALLINT      NOT NULL,
    status    SMALLINT      NOT NULL,
    parent    VARBINARY(16),
    seq       BIGINT        NOT NULL DEFAULT 0,
    floor     BIGINT        NOT NULL DEFAULT 1,
    created   BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, space_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS changes (
    tenant_id  VARBINARY(16) NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    seq        BIGINT        NOT NULL,
    change_id  VARBINARY(16) NOT NULL,
    device_id  VARBINARY(16) NOT NULL,
    device_seq BIGINT        NOT NULL,
    hlc        BIGINT        NOT NULL,
    body       MEDIUMBLOB    NOT NULL,
    PRIMARY KEY (tenant_id, space_id, seq),
    UNIQUE KEY changes_by_id (tenant_id, space_id, change_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS dedupe (
    tenant_id  VARBINARY(16) NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    change_id  VARBINARY(16) NOT NULL,
    device_id  VARBINARY(16) NOT NULL,
    device_seq BIGINT        NOT NULL,
    seq        BIGINT        NOT NULL,
    rejected   VARCHAR(255),
    PRIMARY KEY (tenant_id, space_id, change_id),
    KEY dedupe_by_seq (tenant_id, space_id, seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS device_seqs (
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    device_id VARBINARY(16) NOT NULL,
    last_seq  BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, space_id, device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS members (
    tenant_id  VARBINARY(16) NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    role       INT           NOT NULL,
    state      SMALLINT      NOT NULL,
    PRIMARY KEY (tenant_id, space_id, account_id),
    KEY members_by_account (tenant_id, account_id, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS records (
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    coll      BIGINT        NOT NULL,
    rec       VARBINARY(16) NOT NULL,
    seq       BIGINT        NOT NULL,
    deleted   BOOLEAN       NOT NULL,
    body      MEDIUMBLOB    NOT NULL,
    PRIMARY KEY (tenant_id, space_id, coll, rec)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS outbox (
    id        BIGINT        NOT NULL AUTO_INCREMENT PRIMARY KEY,
    feed      VARCHAR(255)  NOT NULL,
    tenant_id VARBINARY(16) NOT NULL,
    space_id  VARBINARY(16) NOT NULL,
    seq       BIGINT        NOT NULL,
    payload   MEDIUMBLOB    NOT NULL,
    KEY outbox_by_feed (feed, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS blobs (
    tenant_id  VARBINARY(16) NOT NULL,
    blob_id    VARBINARY(16) NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    size       BIGINT        NOT NULL,
    created_ms BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, blob_id, space_id),
    KEY blobs_by_space (tenant_id, space_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS account_identities (
    tenant_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    identity   VARBINARY(32) NOT NULL,
    created_ms BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, account_id),
    KEY account_identities_by_identity (tenant_id, identity)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS devices (
    tenant_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    device_id  VARBINARY(16) NOT NULL,
    sign_key   VARBINARY(32) NOT NULL,
    cert       BLOB          NOT NULL,
    created_ms BIGINT        NOT NULL,
    revoked_ms BIGINT,
    PRIMARY KEY (tenant_id, account_id, device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS windows (
    tenant_id  VARBINARY(16) NOT NULL,
    stream     VARCHAR(255)  NOT NULL,
    `key`      VARCHAR(255)  NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    version    BIGINT        NOT NULL,
    ids        MEDIUMBLOB    NOT NULL,
    updated_ms BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, stream, `key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS account_cards (
    tenant_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    card       BLOB          NOT NULL,
    PRIMARY KEY (tenant_id, account_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS key_events (
    tenant_id    VARBINARY(16) NOT NULL,
    space_id     VARBINARY(16) NOT NULL,
    seq          BIGINT        NOT NULL,
    kind         SMALLINT      NOT NULL,
    member_index BIGINT,
    recipient    VARBINARY(16),
    sender       VARBINARY(16) NOT NULL,
    epoch        BIGINT        NOT NULL,
    payload      MEDIUMBLOB    NOT NULL,
    created_ms   BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, space_id, seq),
    UNIQUE KEY key_events_by_index (tenant_id, space_id, member_index)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
