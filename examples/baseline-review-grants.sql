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
COMMIT;
