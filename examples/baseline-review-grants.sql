-- Dedicated pilot database. This role can read policies across all organizations.
-- Use a separate login without inherited privileges for each reviewer.
\set ON_ERROR_STOP on
BEGIN;
GRANT USAGE ON SCHEMA public TO :"review_role";
GRANT SELECT (id) ON public.organizations TO :"review_role";
GRANT SELECT (organization, generation, reviewers) ON public.baseline_settings TO :"review_role";
GRANT SELECT (organization, generation, revision, policy) ON public.baselines TO :"review_role";
GRANT SELECT (organization, team, generation, policy) ON public.revisions TO :"review_role";
GRANT SELECT (organization, team, generation) ON public.active_canaries TO :"review_role";
-- The runtime grants run this view with the caller's own rights.
GRANT SELECT ON public.canary_rollouts, public.canary_decisions TO :"review_role";
-- Row security hides every row from a login without a policy.
SELECT format('DROP POLICY IF EXISTS %I ON public.%I',policy,tab),
 format('CREATE POLICY %I ON public.%I FOR SELECT TO %I USING (true)',policy,tab,:'review_role')
FROM (SELECT 'read_'||substr(encode(sha256(convert_to(:'review_role','UTF8')),'hex'),1,40) AS policy) p,
 unnest(ARRAY['organizations','baselines','revisions','canary_rollouts','canary_decisions']) AS tab
\gexec
COMMIT;
