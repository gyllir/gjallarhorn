-- Optional scoped reporting login in a dedicated split database (PostgreSQL 16).
-- Run after split-grants.sql as the migration owner, one reports login per team.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = pg_catalog;
-- Reject superusers, bypass roles, indirect privileges and conflicting names.
SELECT 1 / count(*) FROM pg_roles r
 WHERE r.rolname=:'reports_role' AND NOT r.rolsuper AND NOT r.rolbypassrls
 AND NOT r.rolcreaterole AND r.rolname<>:'runtime_role'
 AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=r.oid)
 AND EXISTS (SELECT 1 FROM public.teams WHERE organization=:'organization' AND id=:'team');
ALTER VIEW public.active_canaries SET (security_invoker=true);

-- Only the explicitly named service roles receive policies here. The owner
-- retains maintenance access. Additional direct SQL readers require review.
WITH scopes AS (
 SELECT tab,
 CASE WHEN tab='organizations' THEN format('id=%L',:'organization')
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
COMMIT;
