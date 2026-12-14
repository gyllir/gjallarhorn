-- Enforce review invariants even when a writer omits an application check.
CREATE FUNCTION check_policy_vote() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.policy_proposals p
        JOIN public.principals a ON (a.organization,a.team,a.id)=(p.organization,p.team,p.author)
        JOIN public.principals b ON (b.organization,b.team,b.id)=(p.organization,p.team,NEW.reviewer)
        WHERE (p.organization,p.team,p.id)=(NEW.organization,NEW.team,NEW.id)
          AND b.active AND b.kind IN ('admin','policy')
          AND ((NEW.decision='withdrawn' AND p.author=NEW.reviewer)
            OR (NEW.decision<>'withdrawn' AND p.author<>NEW.reviewer
                AND (a.external_subject IS NULL OR a.external_subject IS DISTINCT FROM b.external_subject)))
          AND (NEW.decision<>'approved' OR EXISTS (
              SELECT 1 FROM public.revisions r
              WHERE (r.organization,r.team,r.generation)=(p.organization,p.team,NEW.generation)
                AND (r.author,r.revision,r.policy)=(p.author,p.revision,p.policy)))
    ) THEN
        RAISE EXCEPTION 'Invalid policy decision' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER policy_vote BEFORE INSERT ON policy_reviews
FOR EACH ROW EXECUTE FUNCTION check_policy_vote();

CREATE FUNCTION require_policy_vote() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public AS $$
BEGIN
    IF (SELECT required FROM public.review_settings
        WHERE organization=NEW.organization AND team=NEW.team
        ORDER BY generation DESC LIMIT 1)
       AND NOT EXISTS (SELECT 1 FROM public.policy_reviews
           WHERE (organization,team,generation)=(NEW.organization,NEW.team,NEW.generation)
           AND decision='approved') THEN
        RAISE EXCEPTION 'Missing policy review' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER reviewed_revision AFTER INSERT ON revisions
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION require_policy_vote();

CREATE FUNCTION check_model_vote() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM public.model_proposals p
        JOIN public.principals a ON (a.organization,a.team,a.id)=(p.organization,p.team,p.author)
        JOIN public.principals b ON (b.organization,b.team,b.id)=(p.organization,NEW.reviewer_team,NEW.reviewer)
        WHERE (p.organization,p.id)=(NEW.organization,NEW.id)
          AND b.active AND b.kind='admin'
          AND ((NEW.decision='withdrawn' AND (p.team,p.author)=(NEW.reviewer_team,NEW.reviewer))
            OR (NEW.decision<>'withdrawn' AND p.author<>NEW.reviewer
                AND (a.external_subject IS NULL OR a.external_subject IS DISTINCT FROM b.external_subject)))
          AND (NEW.decision<>'approved' OR (a.active AND EXISTS (
              SELECT 1 FROM public.judge_catalogs c
              WHERE (c.organization,c.generation)=(p.organization,NEW.generation)
                AND c.generation=p.base_generation+1 AND c.config=p.config
                AND (c.team,c.actor)=(NEW.reviewer_team,NEW.reviewer))))
    ) THEN
        RAISE EXCEPTION 'Invalid model decision' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER model_vote BEFORE INSERT ON model_decisions
FOR EACH ROW EXECUTE FUNCTION check_model_vote();

-- Restrict historical maintenance to the trusted table owner, even if a
-- service login accidentally receives wider table grants.
CREATE FUNCTION protect_history() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
    IF current_user <> (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid=TG_RELID) THEN
        RAISE EXCEPTION 'Owner maintenance required' USING ERRCODE='42501';
    END IF;
    RETURN NULL;
END $$;
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['audit_events','policy_proposals','policy_reviews',
        'model_proposals','model_decisions','revisions','judge_catalogs','review_settings'] LOOP
        EXECUTE format('CREATE TRIGGER history_guard BEFORE UPDATE OR DELETE OR TRUNCATE ON public.%I FOR EACH STATEMENT EXECUTE FUNCTION public.protect_history()',t);
    END LOOP;
END $$;
