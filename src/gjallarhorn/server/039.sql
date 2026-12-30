-- Monthly spending above the team allocation when this grant was issued.
-- Existing tickets have no historical snapshot. Keep their previous ceiling.
ALTER TABLE budget_grants ADD COLUMN spent_at_issue bigint NOT NULL DEFAULT 0
    CHECK (spent_at_issue >= 0);
