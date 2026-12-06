-- Invitations to private spaces by code: filed under an id derived from the code, claimed once, lapsing.
CREATE TABLE IF NOT EXISTS space_invites (
    tenant_id  VARBINARY(16) NOT NULL,
    invite_id  BINARY(16)    NOT NULL,
    space_id   VARBINARY(16) NOT NULL,
    account_id VARBINARY(16) NOT NULL,
    created_ms BIGINT        NOT NULL,
    expires_ms BIGINT        NOT NULL,
    epoch      BIGINT        NOT NULL,
    offer      BLOB          NOT NULL,
    escrow     BLOB          NOT NULL,
    claimed_by VARBINARY(16),
    PRIMARY KEY (tenant_id, invite_id),
    KEY space_invites_space (tenant_id, space_id, created_ms),
    KEY space_invites_claimed (tenant_id, claimed_by)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin
