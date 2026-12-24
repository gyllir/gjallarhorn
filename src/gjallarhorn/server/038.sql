-- Set on receipt when a confirmation met its cited organization policy but no
-- longer meets this newer generation. The record is evidence, not a release.
ALTER TABLE audit_events ADD COLUMN superseded_by bigint CHECK (superseded_by > 0);

-- The reviewer roster belongs to the same append-only history as its approvals.
CREATE TRIGGER history_guard BEFORE UPDATE OR DELETE OR TRUNCATE ON baseline_settings
FOR EACH STATEMENT EXECUTE FUNCTION protect_history();
