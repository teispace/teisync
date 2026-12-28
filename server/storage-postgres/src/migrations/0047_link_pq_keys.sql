-- Hybrid device links (design §7.4, #129): the new device's ML-KEM-768 public key (1184 bytes), beside its box key,
-- for links and recovery contacts' asks. NULL from a device made before, which gets the classic seal.
ALTER TABLE device_links ADD COLUMN IF NOT EXISTS pq bytea;
ALTER TABLE contact_asks ADD COLUMN IF NOT EXISTS pq bytea;
