-- The monthly allocation still bounds grants without an earlier deadline.
ALTER TABLE budget_grants ADD COLUMN expires_at timestamptz;
