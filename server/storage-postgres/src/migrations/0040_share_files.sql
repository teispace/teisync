-- Files in a share link (#173): a copy the device sealed for the link is held by the link's space like any file
-- (quotas count it), marked with the link it is for. Only that link serves it, and the hold ends with the link.
-- share_links.live_proof now holds every new link's proof of an open, which its files need too.
ALTER TABLE blobs ADD COLUMN IF NOT EXISTS share_link bytea;
CREATE INDEX IF NOT EXISTS blobs_by_share ON blobs (tenant_id, share_link);
