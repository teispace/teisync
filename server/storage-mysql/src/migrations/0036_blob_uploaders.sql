-- Files no space holds yet: the account that first asked to upload each one (#188). Only it may commit the file then,
-- and the row goes when a space first holds the file or garbage collection is done with it (an erased account's
-- rows name the nil account until then).
CREATE TABLE IF NOT EXISTS blob_uploaders (
    tenant_id  VARBINARY(16) NOT NULL,
    blob_id    VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    PRIMARY KEY (tenant_id, blob_id),
    KEY blob_uploaders_by_account (tenant_id, account_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
