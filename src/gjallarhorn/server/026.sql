-- Retired IDs remain reserved. Discard legacy payload fingerprints as well.
ALTER TABLE audit_events DROP CONSTRAINT event_or_receipt, DROP COLUMN receipt_hash;
CREATE TRIGGER history_guard BEFORE UPDATE OR DELETE OR TRUNCATE ON budget_grants
FOR EACH STATEMENT EXECUTE FUNCTION public.protect_history();
