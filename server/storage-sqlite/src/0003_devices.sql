-- Device signing keys (design §7.2): an account's identity key is pinned at its first device.
CREATE TABLE IF NOT EXISTS account_identities (
    tenant_id  BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    identity   BLOB    NOT NULL,
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, account_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS devices (
    tenant_id  BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    device_id  BLOB    NOT NULL,
    sign_key   BLOB    NOT NULL,
    cert       BLOB    NOT NULL,
    created_ms INTEGER NOT NULL,
    revoked_ms INTEGER,
    PRIMARY KEY (tenant_id, account_id, device_id)
) WITHOUT ROWID;
