DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['baselines','finding_updates','decision_archives','decision_exports'] LOOP
        EXECUTE format('CREATE TRIGGER history_guard BEFORE UPDATE OR DELETE OR TRUNCATE ON public.%I FOR EACH STATEMENT EXECUTE FUNCTION public.protect_history()',t);
    END LOOP;
END $$;
CREATE TRIGGER history_guard BEFORE DELETE OR TRUNCATE OR UPDATE OF
    organization,team,device,request_id,case_id,placed_at,placed_by ON decision_holds
    FOR EACH STATEMENT EXECUTE FUNCTION public.protect_history();
CREATE FUNCTION public.release_hold_once() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.released_at IS NOT NULL OR NEW.released_by IS DISTINCT FROM session_user
        OR NEW.released_at IS NULL THEN
        RAISE EXCEPTION 'Invalid hold release' USING ERRCODE='42501';
    END IF;
    NEW.released_at := clock_timestamp();
    RETURN NEW;
END $$;
CREATE TRIGGER release_once BEFORE UPDATE ON decision_holds
    FOR EACH ROW EXECUTE FUNCTION public.release_hold_once();
ALTER TABLE organizations ADD COLUMN team_archive_limit integer NOT NULL
    DEFAULT 10000 CHECK (team_archive_limit > 0);
