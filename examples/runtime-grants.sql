-- Dedicated PostgreSQL database. Supply two dedicated login names.
-- Without organization and team the reader sees no team rows.
\set ON_ERROR_STOP on
\if :{?combined_pilot}
\else
  \set combined_pilot false
\endif
BEGIN;
SET LOCAL search_path = pg_catalog;
\if :combined_pilot
  -- Never mix the disposable combined pilot with a split database.
  SELECT 1 / (NOT EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace
      AND relrowsecurity))::int;
\else
  SELECT 1 / (count(*)=2)::int FROM pg_roles r
   WHERE r.rolname IN (:'runtime_role',:'reports_role') AND r.rolcanlogin
     AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
     AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid)
     AND NOT EXISTS (SELECT FROM pg_class WHERE relowner=r.oid AND relnamespace='public'::regnamespace);
\endif

GRANT USAGE ON SCHEMA public TO :"runtime_role";
GRANT EXECUTE ON FUNCTION public.receipt_matches(text,text,text,uuid,jsonb), public.challenge_matches(text,text,text,uuid,text) TO :"runtime_role";
GRANT SELECT ON
    public.gjallarhorn_migrations,
    public.principals,
    public.organizations,
    public.report_subjects, public.report_thresholds,
    public.device_layers,
    public.assigned_reviewers,
    public.teams,
    public.agent_registrations,
    public.judge_catalogs,
    public.model_proposals, public.model_decisions,
    public.judge_usage,
    public.judge_failover,
    public.judge_comparisons,
    public.review_settings,
    public.policy_proposals,
    public.policy_reviews,
    public.canary_rollouts,
    public.canary_decisions,
    public.active_canaries,
    public.limited_revisions,
    public.revisions,
    public.device_reports,
    public.audit_events
TO :"runtime_role";
REVOKE SELECT ON public.baselines FROM :"runtime_role";
GRANT SELECT (organization, generation, revision, policy, created_at)
ON public.baselines TO :"runtime_role";
GRANT INSERT ON public.canary_rollouts, public.canary_decisions TO :"runtime_role";
GRANT INSERT ON public.policy_proposals, public.policy_reviews, public.revisions, public.audit_events, public.device_reports
TO :"runtime_role";
GRANT UPDATE (generation, baseline_generation, peer_generations, signer, expires_at, last_report)
ON public.device_reports TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE ON public.audit_heads, public.audit_rates TO :"runtime_role";
GRANT SELECT, INSERT ON public.budget_grants TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE (day,units) ON public.judge_device_usage TO :"runtime_role";
GRANT INSERT ON public.judge_catalogs, public.judge_usage, public.judge_comparisons TO :"runtime_role";
GRANT INSERT, UPDATE (failed_once, remaining) ON public.judge_failover TO :"runtime_role";
GRANT UPDATE (calls, units, successes, elapsed_ms) ON public.judge_usage TO :"runtime_role";
GRANT UPDATE (attempts) ON public.judge_comparisons TO :"runtime_role";
GRANT SELECT, INSERT ON public.finding_updates TO :"runtime_role";
GRANT INSERT ON public.model_proposals, public.model_decisions TO :"runtime_role";
\if :combined_pilot
  \echo 'Disposable combined pilot. Audit read and write privileges share a login.'
\else

REVOKE SELECT ON public.audit_events, public.report_subjects, public.report_thresholds FROM :"runtime_role";
REVOKE SELECT,INSERT ON public.finding_updates FROM :"runtime_role";
GRANT USAGE ON SCHEMA public TO :"reports_role";
GRANT SELECT ON public.gjallarhorn_migrations, public.principals, public.revisions,
    public.agent_registrations, public.audit_events, public.audit_heads,
    public.report_subjects, public.report_thresholds, public.device_reports,
    public.device_layers, public.limited_revisions, public.active_canaries, public.canary_rollouts, public.canary_decisions,
    public.review_settings, public.policy_reviews, public.organizations,
    public.judge_usage, public.finding_updates TO :"reports_role";
GRANT SELECT (organization, generation, revision, policy, created_at)
ON public.baselines TO :"reports_role";
-- Case notes are append-only. Reader credentials do not update audit history.
GRANT INSERT ON public.finding_updates TO :"reports_role";

SELECT 1 / (NOT (has_any_column_privilege(:'runtime_role','public.audit_events','SELECT')
   OR has_any_column_privilege(:'reports_role','public.audit_events','INSERT')
   OR has_any_column_privilege(:'reports_role','public.revisions','INSERT')))::int;
\if :{?organization}
  SELECT 1 / (EXISTS (SELECT FROM public.teams WHERE organization=:'organization' AND id=:'team'))::int;
\else
  \if :{?team}
    \echo 'Set organization and team together.'
    SELECT 1/0;
  \endif
  \echo 'No team supplied. Reporting will remain locked.'
  \set organization ''
  \set team ''
\endif
ALTER VIEW public.active_canaries SET (security_invoker=true);

-- Only the explicitly named service roles receive policies here. The owner
-- retains maintenance access. Additional direct SQL readers require review.
WITH scopes AS (
 SELECT tab,
 CASE WHEN :'organization'='' THEN 'false'
 WHEN tab='organizations' THEN format('id=%L',:'organization')
 WHEN tab IN ('baselines','report_thresholds') THEN format('organization=%L',:'organization')
 ELSE format('organization=%L AND team=%L',:'organization',:'team') END AS predicate
 FROM unnest(ARRAY['principals','revisions','agent_registrations','audit_events',
    'device_layers','audit_heads','report_subjects','report_thresholds','device_reports',
    'canary_rollouts','canary_decisions','review_settings','policy_reviews',
    'organizations','judge_usage','finding_updates','baselines']) AS tab
)
SELECT format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',tab),
 format('DROP POLICY IF EXISTS %I ON public.%I','ops_'||substr(encode(sha256(convert_to(:'runtime_role','UTF8')),'hex'),1,40),tab),
 format('CREATE POLICY %I ON public.%I TO %I USING (true) WITH CHECK (true)',
     'ops_'||substr(encode(sha256(convert_to(:'runtime_role','UTF8')),'hex'),1,40),tab,:'runtime_role'),
 format('DROP POLICY IF EXISTS %I ON public.%I','team_'||substr(encode(sha256(convert_to(:'reports_role','UTF8')),'hex'),1,40),tab),
 format('CREATE POLICY %I ON public.%I TO %I USING (%s) WITH CHECK (%s)',
     'team_'||substr(encode(sha256(convert_to(:'reports_role','UTF8')),'hex'),1,40),tab,:'reports_role',predicate,predicate)
FROM scopes ORDER BY tab
\gexec
\endif
COMMIT;
\set gj_split_applied true
