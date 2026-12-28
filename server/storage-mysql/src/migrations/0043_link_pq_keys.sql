-- Hybrid device links (design §7.4, #129): the new device's ML-KEM-768 public key (1184 bytes), beside its box key,
-- for links and recovery contacts' asks. NULL from a device made before, which gets the classic seal.
ALTER TABLE device_links ADD COLUMN pq VARBINARY(1184);
ALTER TABLE contact_asks ADD COLUMN pq VARBINARY(1184);
