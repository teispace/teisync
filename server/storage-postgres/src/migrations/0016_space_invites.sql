-- Invitations to private spaces by code: filed under an id derived from the code, claimed once, lapsing.
CREATE TABLE IF NOT EXISTS space_invites (
    tenant_id  bytea  NOT NULL,
    invite_id  bytea  NOT NULL,
    space_id   bytea  NOT NULL,
    account_id bytea  NOT NULL,
    created_ms bigint NOT NULL,
    expires_ms bigint NOT NULL,
    epoch      bigint NOT NULL,
    offer      bytea  NOT NULL,
    escrow     bytea  NOT NULL,
    claimed_by bytea,
    PRIMARY KEY (tenant_id, invite_id)
);
CREATE INDEX IF NOT EXISTS space_invites_space ON space_invites (tenant_id, space_id, created_ms);
CREATE INDEX IF NOT EXISTS space_invites_claimed ON space_invites (tenant_id, claimed_by);
