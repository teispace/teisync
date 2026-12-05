-- The bytes of the changes a space stores (for the private space size quota), kept by commit and prune.
ALTER TABLE spaces ADD COLUMN IF NOT EXISTS bytes bigint NOT NULL DEFAULT 0;
UPDATE spaces SET bytes = (
    SELECT COALESCE(SUM(octet_length(c.body)), 0) FROM changes c
    WHERE c.tenant_id = spaces.tenant_id AND c.space_id = spaces.space_id
);
