-- Files: when a hold ends by its field's retention (design §9, #176); NULL keeps it until released.
ALTER TABLE blobs ADD COLUMN IF NOT EXISTS expires_ms bigint;
