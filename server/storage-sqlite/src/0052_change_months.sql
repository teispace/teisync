-- Load by recency in private spaces (design §6.3, §7.2): each sealed change under every blinded month (16 bytes) its
-- months index names, so a member's device takes back the changes of an old record's month. A row whose change left the
-- log is skipped when read.
CREATE TABLE IF NOT EXISTS change_months (
    tenant_id  BLOB    NOT NULL,
    space_id   BLOB    NOT NULL,
    month      BLOB    NOT NULL,
    change_seq INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, space_id, month, change_seq)
) WITHOUT ROWID;
