-- Load by recency in private spaces (design §6.3, §7.2): each sealed change under every blinded month (16 bytes) its
-- months index names, so a member's device takes back the changes of an old record's month. A row whose change left the
-- log is skipped when read.
CREATE TABLE IF NOT EXISTS change_months (
    tenant_id  VARBINARY(16) NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    month      VARBINARY(16) NOT NULL,
    change_seq BIGINT        NOT NULL,
    PRIMARY KEY (tenant_id, space_id, month, change_seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
