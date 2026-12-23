-- The account each device writes for in a space (design §14.1 G1, #156): bound when the space first takes a change
-- of the device's, from the session's account. A record's created_by and updated_by come from its stamps' devices.
CREATE TABLE IF NOT EXISTS space_authors (
    tenant_id  bytea NOT NULL,
    space_id   bytea NOT NULL,
    device_id  bytea NOT NULL,
    account_id bytea NOT NULL,
    PRIMARY KEY (tenant_id, space_id, device_id)
);
-- Erasing an account points its devices' bindings at the nil account.
CREATE INDEX IF NOT EXISTS space_authors_by_account ON space_authors (tenant_id, account_id);
-- A device writes for one account in every space of the tenant.
CREATE INDEX IF NOT EXISTS space_authors_by_device ON space_authors (tenant_id, device_id);
