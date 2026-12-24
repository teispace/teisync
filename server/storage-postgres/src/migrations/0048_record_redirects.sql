-- Redirects (design §4.3, #159): the record that stands for a materialised record a redirect made a duplicate.
ALTER TABLE records ADD COLUMN IF NOT EXISTS redirect_to bytea;
