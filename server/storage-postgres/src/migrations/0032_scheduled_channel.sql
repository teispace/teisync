-- A silence timer may name an ephemeral channel of its space whose messages from the account count as extends
-- (design §14.2 B6). heard_ms is when the account was last heard there: the timer doesn't fire before that plus its
-- silence. The message path raises it, at most every few seconds per node, without touching due_ms or generation.
ALTER TABLE scheduled_notify ADD COLUMN IF NOT EXISTS channel text;
ALTER TABLE scheduled_notify ADD COLUMN IF NOT EXISTS heard_ms bigint NOT NULL DEFAULT 0;
