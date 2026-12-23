-- Files no space holds yet: the account that first asked to upload each one (#188). Only it may commit the file then,
-- and the row goes when a space first holds the file or garbage collection is done with it (an erased account's
-- rows name the nil account until then).
CREATE TABLE IF NOT EXISTS blob_uploaders (
    tenant_id  BLOB NOT NULL,
    blob_id    BLOB NOT NULL,
    account_id BLOB NOT NULL,
    PRIMARY KEY (tenant_id, blob_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS blob_uploaders_by_account ON blob_uploaders (tenant_id, account_id);
