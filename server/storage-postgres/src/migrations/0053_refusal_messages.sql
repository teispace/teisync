-- What a refused change's device was told, beside the code in `rejected`, so a device that asks again because the
-- answer was lost gets the same words (#444). NULL for accepted changes, and for refusals stored before this or by a
-- node without it: those answer with the code alone.
ALTER TABLE dedupe ADD COLUMN IF NOT EXISTS message text;
