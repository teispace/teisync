-- Load by recency in private spaces (design §6.3, §7.2): each sealed change under every blinded month (16 bytes) its
-- months index names, so a member's device takes back the changes of an old record's month. A row whose change left the
-- log is skipped when read.
CREATE TABLE change_months (
    tenant_id  bytea  NOT NULL,
    space_id   bytea  NOT NULL,
    month      bytea  NOT NULL,
    change_seq bigint NOT NULL,
    PRIMARY KEY (tenant_id, space_id, month, change_seq)
);
-- `spaces.months_seq` is the mark of the back-fill: every change of the space up to it is indexed or carries no months
-- index. Only the back-fill moves it, so changes a node without this build took stay above it until read. It sits on
-- the space's row so it goes with the space, whichever build deletes it.
ALTER TABLE spaces ADD COLUMN IF NOT EXISTS months_seq bigint NOT NULL DEFAULT 0;
