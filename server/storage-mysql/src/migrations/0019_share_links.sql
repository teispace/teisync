-- Share links (#173): a sealed snapshot opened without an account, by link id. The key is never here.
-- max_opens 0 is no cap; the body is emptied by the open that spends the last one.
CREATE TABLE IF NOT EXISTS share_links (
    tenant_id    VARBINARY(16) NOT NULL,
    link_id      BINARY(16)    NOT NULL,
    space_id     VARBINARY(16) NOT NULL,
    account_id   VARBINARY(16) NOT NULL,
    created_ms   BIGINT        NOT NULL,
    expires_ms   BIGINT        NOT NULL,
    max_opens    BIGINT        NOT NULL,
    opens        BIGINT        NOT NULL DEFAULT 0,
    pin_check    VARBINARY(32),
    pin_failures BIGINT        NOT NULL DEFAULT 0,
    body         MEDIUMBLOB    NOT NULL,
    PRIMARY KEY (tenant_id, link_id),
    KEY share_links_space (tenant_id, space_id, created_ms),
    KEY share_links_account (tenant_id, account_id),
    KEY share_links_expiry (tenant_id, expires_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
