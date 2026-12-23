-- Files in a share link (#173): a copy the device sealed for the link is held by the link's space like any file
-- (quotas count it), marked with the link it is for. Only that link serves it, and the hold ends with the link.
-- share_links.open_proof keeps every new link's proof of an open (its files need it, live part or not); live_proof
-- stays as it was, for links with a live part, so nodes that predate this column read new links unchanged.
ALTER TABLE blobs ADD COLUMN IF NOT EXISTS share_link bytea;
CREATE INDEX IF NOT EXISTS blobs_by_share ON blobs (tenant_id, share_link);
ALTER TABLE share_links ADD COLUMN IF NOT EXISTS open_proof bytea;
