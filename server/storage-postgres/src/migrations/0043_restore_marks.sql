-- Restore safety (design §6.5, #184): a restore marks every stored device sequence, since the database lost the
-- changes pushed after its restore point. A marked device may go on past a gap once; its next commit clears the mark.
ALTER TABLE device_seqs ADD COLUMN IF NOT EXISTS restored boolean NOT NULL DEFAULT false;
