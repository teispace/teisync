-- Share links (#173): a sealed snapshot opened without an account, by link id. The key is never here.
-- max_opens 0 is no cap; the body is emptied by the open that spends the last one.
CREATE TABLE IF NOT EXISTS share_links (
    tenant_id    bytea  NOT NULL,
    link_id      bytea  NOT NULL,
    space_id     bytea  NOT NULL,
    account_id   bytea  NOT NULL,
    created_ms   bigint NOT NULL,
    expires_ms   bigint NOT NULL,
    max_opens    bigint NOT NULL,
    opens        bigint NOT NULL DEFAULT 0,
    pin_check    bytea,
    pin_failures bigint NOT NULL DEFAULT 0,
    body         bytea  NOT NULL,
    PRIMARY KEY (tenant_id, link_id)
);
CREATE INDEX IF NOT EXISTS share_links_space ON share_links (tenant_id, space_id, created_ms);
CREATE INDEX IF NOT EXISTS share_links_account ON share_links (tenant_id, account_id);
CREATE INDEX IF NOT EXISTS share_links_expiry ON share_links (tenant_id, expires_ms);
