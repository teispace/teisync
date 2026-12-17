-- An account's earlier identities still name it (design §7.3): wraps and removals that name an identity the account
-- moved away from find the account by it.
CREATE INDEX IF NOT EXISTS identity_changes_by_old ON identity_changes (tenant_id, old_identity);
