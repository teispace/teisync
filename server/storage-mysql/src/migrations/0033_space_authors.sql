-- The account each device writes for in a space (design §14.1 G1, #156): bound when the space first takes a change
-- of the device's, from the session's account. A record's created_by and updated_by come from its stamps' devices.
CREATE TABLE IF NOT EXISTS space_authors (
    tenant_id  VARBINARY(16) NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    device_id  VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    PRIMARY KEY (tenant_id, space_id, device_id),
    -- Erasing an account points its devices' bindings at the nil account.
    KEY space_authors_by_account (tenant_id, account_id),
    -- A device writes for one account in every space of the tenant.
    KEY space_authors_by_device (tenant_id, device_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
