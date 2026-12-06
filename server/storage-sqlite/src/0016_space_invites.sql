-- Invitations to private spaces by code: filed under an id derived from the code, claimed once, lapsing.
CREATE TABLE IF NOT EXISTS space_invites (
    tenant_id  BLOB    NOT NULL,
    invite_id  BLOB    NOT NULL,
    space_id   BLOB    NOT NULL,
    account_id BLOB    NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    epoch      INTEGER NOT NULL,
    offer      BLOB    NOT NULL,
    escrow     BLOB    NOT NULL,
    claimed_by BLOB,
    PRIMARY KEY (tenant_id, invite_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS space_invites_space ON space_invites (tenant_id, space_id, created_ms);
CREATE INDEX IF NOT EXISTS space_invites_claimed ON space_invites (tenant_id, claimed_by);
