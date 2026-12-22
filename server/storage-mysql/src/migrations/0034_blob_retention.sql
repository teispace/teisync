-- Files: when a hold ends by its field's retention (design §9, #176); NULL keeps it until released.
ALTER TABLE blobs ADD COLUMN expires_ms BIGINT NULL;
