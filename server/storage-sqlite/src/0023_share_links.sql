-- Share links (#173): a sealed snapshot opened without an account, by link id. The key is never here.
-- max_opens 0 is no cap; the body is emptied by the open that spends the last one.
CREATE TABLE IF NOT EXISTS share_links (
    tenant_id    BLOB    NOT NULL,
    link_id      BLOB    NOT NULL,
    space_id     BLOB    NOT NULL,
    account_id   BLOB    NOT NULL,
    created_ms   INTEGER NOT NULL,
    expires_ms   INTEGER NOT NULL,
    max_opens    INTEGER NOT NULL,
    opens        INTEGER NOT NULL DEFAULT 0,
    pin_check    BLOB,
    pin_failures INTEGER NOT NULL DEFAULT 0,
    body         BLOB    NOT NULL,
    PRIMARY KEY (tenant_id, link_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS share_links_space ON share_links (tenant_id, space_id, created_ms);
CREATE INDEX IF NOT EXISTS share_links_account ON share_links (tenant_id, account_id);
CREATE INDEX IF NOT EXISTS share_links_expiry ON share_links (tenant_id, expires_ms);
