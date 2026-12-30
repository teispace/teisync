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
-- `spaces.months_seq` is the mark of the back-fill: every change of the space up to it is indexed or carries no months
-- index. Only the back-fill moves it, so changes a node without this build took stay above it until read. It sits on
-- the space's row so it goes with the space, whichever build deletes it.
ALTER TABLE spaces ADD COLUMN months_seq BIGINT NOT NULL DEFAULT 0;
