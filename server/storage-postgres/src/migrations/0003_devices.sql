-- Device signing keys (design §7.2): an account's identity key is pinned at its first device.
CREATE TABLE account_identities (
    tenant_id  bytea   NOT NULL,
    account_id bytea   NOT NULL,
    identity   bytea   NOT NULL,
    created_ms bigint  NOT NULL,
    PRIMARY KEY (tenant_id, account_id)
);
CREATE TABLE devices (
    tenant_id  bytea   NOT NULL,
    account_id bytea   NOT NULL,
    device_id  bytea   NOT NULL,
    sign_key   bytea   NOT NULL,
    cert       bytea   NOT NULL,
    created_ms bigint  NOT NULL,
    revoked_ms bigint ,
    PRIMARY KEY (tenant_id, account_id, device_id)
);
