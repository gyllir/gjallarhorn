-- A canary fallback is fixed in the same transaction as the candidate.
-- Never attach a new rollback to a previously published revision.
CREATE FUNCTION check_canary_attachment() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.revisions r
        WHERE (r.organization,r.team,r.generation)=(NEW.organization,NEW.team,NEW.generation)
        AND r.xmin=pg_current_xact_id()::xid) THEN
        RAISE EXCEPTION 'Missing new canary revision' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER canary_attachment BEFORE INSERT ON canary_rollouts
FOR EACH ROW EXECUTE FUNCTION check_canary_attachment();
CREATE TRIGGER history_guard BEFORE UPDATE OR DELETE OR TRUNCATE ON canary_rollouts
FOR EACH STATEMENT EXECUTE FUNCTION protect_history();
CREATE TRIGGER history_guard BEFORE UPDATE OR DELETE OR TRUNCATE ON canary_decisions
FOR EACH STATEMENT EXECUTE FUNCTION protect_history();

CREATE OR REPLACE FUNCTION require_policy_vote() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF (SELECT required FROM public.review_settings
        WHERE organization=NEW.organization AND team=NEW.team
        ORDER BY generation DESC LIMIT 1)
       AND NOT EXISTS (SELECT 1 FROM public.policy_reviews
           WHERE (organization,team,generation)=(NEW.organization,NEW.team,NEW.generation)
           AND decision='approved')
       AND NOT EXISTS (
           SELECT 1 FROM public.canary_rollouts c
           JOIN public.canary_decisions d USING (organization,team,generation)
           WHERE (c.organization,c.team,c.generation)=(NEW.organization,NEW.team,NEW.generation-1)
             AND (c.rollback_revision,c.rollback_policy)=(NEW.revision,NEW.policy)
             AND c.xmin<>pg_current_xact_id()::xid
             AND d.xmin=pg_current_xact_id()::xid
             AND d.decision='aborted' AND d.actor=NEW.author
       ) THEN
        RAISE EXCEPTION 'Missing policy review' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
