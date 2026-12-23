-- A share link may follow an ephemeral channel of its space (#173, its live part). live_channel names it;
-- live_proof is SHA-256("teisync/v1/link/live" ‖ id ‖ sealed body), which only someone who opened the link computes
-- and sends to follow it. Kept apart from the body, which the last open empties. Both NULL for a snapshot only.
ALTER TABLE share_links ADD COLUMN IF NOT EXISTS live_channel text;
ALTER TABLE share_links ADD COLUMN IF NOT EXISTS live_proof bytea;
