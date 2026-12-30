-- Dedicated PostgreSQL database. Supply two dedicated login names.
-- Without organization and team each service sees no team rows.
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
GRANT SELECT, INSERT, UPDATE (spent) ON public.budget_grants TO :"runtime_role";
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
    public.finding_updates TO :"reports_role";
REVOKE SELECT ON public.judge_usage FROM :"reports_role";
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
  \echo 'No team supplied. Both services will remain locked.'
  \set organization ''
  \set team ''
\endif
ALTER VIEW public.active_canaries SET (security_invoker=true);

-- Only the database owner maintains these bindings. Use the role OID so a
-- dropped and recreated login cannot inherit a former service assignment.
CREATE TABLE IF NOT EXISTS public.gj_service_scopes (
    login oid PRIMARY KEY, organization text NOT NULL, team text NOT NULL
);
REVOKE ALL ON public.gj_service_scopes FROM PUBLIC;
INSERT INTO public.gj_service_scopes
 SELECT oid, :'organization', :'team' FROM pg_roles
 WHERE rolname IN (:'runtime_role',:'reports_role')
 ON CONFLICT (login) DO UPDATE SET organization=excluded.organization,team=excluded.team;

-- RLS hides foreign identities. Return only the local conflict bit and
-- the relationship of a local administrator to an open proposal.
CREATE OR REPLACE VIEW public.gj_duty_conflicts WITH (security_barrier=true) AS
 SELECT p.organization,p.team,p.id
 FROM public.principals p JOIN public.gj_service_scopes s USING (organization,team)
 WHERE s.login=quote_ident(current_user)::regrole AND p.active AND EXISTS (
   SELECT FROM public.principals other WHERE other.organization=p.organization
   AND other.external_subject=p.external_subject AND other.active AND other.kind<>p.kind);
GRANT SELECT ON public.gj_duty_conflicts TO :"runtime_role", :"reports_role";

CREATE OR REPLACE VIEW public.gj_model_review WITH (security_barrier=true) AS
 SELECT p.organization,p.id,b.team AS reviewer_team,b.id AS reviewer,
        a.active AND a.kind='admin' AS active,
        a.external_subject IS NOT NULL AND a.external_subject=b.external_subject AS same_subject
 FROM public.gj_service_scopes s
 JOIN public.principals b ON (b.organization,b.team)=(s.organization,s.team)
 JOIN public.model_proposals p ON p.organization=s.organization
 JOIN public.principals a ON (a.organization,a.team,a.id)=(p.organization,p.team,p.author)
 WHERE s.login=quote_ident(current_user)::regrole AND b.active AND b.kind='admin'
 AND NOT EXISTS (SELECT FROM public.model_decisions d
                 WHERE (d.organization,d.id)=(p.organization,p.id));
GRANT SELECT ON public.gj_model_review TO :"runtime_role";
-- The trigger repeats the identity check at insertion under the table owner.
ALTER FUNCTION public.check_model_vote() SET search_path = pg_catalog;
ALTER FUNCTION public.check_model_vote() SECURITY DEFINER;
REVOKE ALL ON FUNCTION public.check_model_vote() FROM PUBLIC;

-- Revalidate only canary IDs named in the current or proposed catalog.
-- Do not expose a directory or a general device lookup across teams.
CREATE OR REPLACE VIEW public.gj_proposed_canaries WITH (security_barrier=true) AS
 WITH named AS (
   SELECT p.organization,p.config FROM public.gj_model_review r
   JOIN public.model_proposals p USING (organization,id)
   UNION ALL
   (SELECT c.organization,c.config FROM public.judge_catalogs c
    JOIN public.gj_service_scopes s USING (organization)
    WHERE s.login=quote_ident(current_user)::regrole ORDER BY c.generation DESC LIMIT 1)
 )
 SELECT DISTINCT p.organization,t.key AS team,device.id FROM named p
 CROSS JOIN LATERAL jsonb_each(p.config->'teams') t
 CROSS JOIN LATERAL jsonb_array_elements_text(t.value->'devices') device(id)
 JOIN public.principals d ON (d.organization,d.team,d.id)=(p.organization,t.key,device.id)
 WHERE d.active AND d.kind='device';
GRANT SELECT ON public.gj_proposed_canaries TO :"runtime_role";

-- Owner views and exact-match functions also need a boundary. The functions
-- run as the owner, so use the authenticated login inside those functions.
CREATE OR REPLACE VIEW public.assigned_reviewers WITH (security_barrier=true) AS
 SELECT d.organization,d.team,d.device,r.reviewer
 FROM public.report_subjects d JOIN public.reviewer_owners r USING (organization,subject)
 JOIN public.gj_service_scopes s USING (organization,team)
 LEFT JOIN public.revoked_bindings b ON (b.organization,b.binding)=(d.organization,d.subject)
 WHERE b.binding IS NULL AND s.login=quote_ident(current_user)::regrole;

CREATE OR REPLACE FUNCTION public.receipt_matches(text,text,text,uuid,jsonb)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
 SELECT EXISTS (SELECT FROM public.audit_events JOIN public.gj_service_scopes USING (organization,team)
   WHERE login=quote_ident(session_user)::regrole AND organization=$1 AND team=$2 AND device=$3 AND request_id=$4 AND event=$5)
$$;
CREATE OR REPLACE FUNCTION public.challenge_matches(text,text,text,uuid,text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
 SELECT EXISTS (SELECT FROM public.audit_events JOIN public.gj_service_scopes USING (organization,team)
   WHERE login=quote_ident(session_user)::regrole AND organization=$1 AND team=$2 AND device=$3 AND request_id=$4
   AND event->'confirmation'->>'challenge'=$5)
$$;

-- Optional organization-wide reporting. These owner views expose closed
-- aggregate cells only. Neither underlying table gets a broader RLS policy.
CREATE OR REPLACE VIEW public.gj_org_signals WITH (security_barrier=true) AS
 SELECT e.organization,event->>'action_class' AS name,event->>'verdict' AS detail,
   event->>'reason' AS basis,coalesce(event->'confirmation'->>'outcome','unanswered') AS outcome
 FROM public.audit_events e JOIN public.report_subjects USING(organization,team,device)
 JOIN public.gj_service_scopes s USING(organization)
 LEFT JOIN public.report_thresholds t USING(organization)
 CROSS JOIN (SELECT date_bin(interval '720 hours',transaction_timestamp(),
    timestamptz '2026-01-01 00:00:00+00') AS stamp) w
 WHERE s.login=quote_ident(current_user)::regrole AND received_at>=stamp-interval '720 hours' AND received_at<stamp
   AND (event->>'mode'<>'observe' OR event->>'response'='block') AND event->>'source'<>'kiro_replay'
   AND event->>'verdict' IN ('review','deny','error') AND event->>'action_class' IS NOT NULL
 GROUP BY 1,2,3,4,5,t.minimum HAVING count(DISTINCT subject)>=coalesce(t.minimum,5);
CREATE OR REPLACE VIEW public.gj_org_lengths WITH (security_barrier=true) AS
 SELECT organization,band,attempts FROM (
   SELECT e.organization,event->>'length_band' AS band,count(*) AS attempts,
      bool_and(count(DISTINCT subject)>=coalesce(t.minimum,5)) OVER () AS permitted
   FROM public.audit_events e JOIN public.report_subjects USING(organization,team,device)
   JOIN public.gj_service_scopes s USING(organization)
   LEFT JOIN public.report_thresholds t USING(organization)
   CROSS JOIN (SELECT date_bin(interval '720 hours',transaction_timestamp(),
      timestamptz '2026-01-01 00:00:00+00') AS stamp) w
   WHERE s.login=quote_ident(current_user)::regrole AND received_at>=stamp-interval '720 hours' AND received_at<stamp
     AND event->>'kind'='shell.exec' AND event->>'source'<>'kiro_replay' AND event->>'length_band' IS NOT NULL
   GROUP BY 1,2,t.minimum
 ) cells WHERE permitted;
REVOKE ALL ON public.gj_org_signals,public.gj_org_lengths FROM PUBLIC, :"reports_role";
\if :{?organization_reports}
  \if :organization_reports
    GRANT SELECT ON public.gj_org_signals,public.gj_org_lengths TO :"reports_role";
  \endif
\endif

-- A peer's staged revisions and device cohort must stay private. Project
-- only the generations available for full-team assignment.
CREATE OR REPLACE VIEW public.gj_peer_generations WITH (security_barrier=true) AS
 SELECT DISTINCT l.organization,l.peer,v.generation
 FROM public.gj_service_scopes s
 JOIN public.device_layers l USING(organization,team)
 JOIN public.principals p ON (p.organization,p.team,p.id)=(l.organization,l.team,l.device)
 JOIN public.revisions v ON (v.organization,v.team)=(l.organization,l.peer)
 LEFT JOIN public.canary_rollouts c ON (c.organization,c.team,c.generation)=(v.organization,v.team,v.generation)
 LEFT JOIN public.canary_decisions d ON (d.organization,d.team,d.generation)=(v.organization,v.team,v.generation)
 WHERE s.login=quote_ident(current_user)::regrole AND p.active AND p.kind='device'
   AND (c.generation IS NULL OR d.decision='promoted');
GRANT SELECT ON public.gj_peer_generations TO :"runtime_role";

-- Organization budgets and model governance need shared totals and catalog
-- history. An active membership additionally permits reading peer policies.
WITH bounds AS (
 SELECT format('organization=%L',:'organization') AS org,
        format('organization=%L AND team=%L',:'organization',:'team') AS own,
        '(organization,team,generation) IN (SELECT organization,peer,generation FROM public.gj_peer_generations)' AS peer
), scopes AS (
 SELECT tab,
 CASE WHEN :'organization'='' THEN 'false'
 WHEN tab='organizations' THEN format('id=%L',:'organization')
 WHEN tab IN ('baselines','report_thresholds','teams') THEN org
 WHEN tab='model_decisions' THEN format('organization=%L AND reviewer_team=%L',:'organization',:'team')
 ELSE own END AS predicate,
 CASE WHEN :'organization'='' THEN 'false'
 WHEN tab IN ('judge_catalogs','model_proposals','model_decisions','judge_usage','budget_grants') THEN org
 WHEN tab='revisions' THEN format('(%s) OR (%s)',own,peer)
 END AS shared
 FROM bounds,unnest(ARRAY['principals','revisions','agent_registrations','audit_events',
    'device_layers','audit_heads','report_subjects','report_thresholds','device_reports',
    'canary_rollouts','canary_decisions','review_settings','policy_reviews',
    'organizations','judge_usage','finding_updates','baselines','teams','audit_rates',
    'judge_catalogs','model_proposals','model_decisions','budget_grants','judge_device_usage',
    'judge_failover','judge_comparisons','policy_proposals','decision_archives']) AS tab
)
-- A login can move between services. Remove its policies for both.
SELECT format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',tab),
 format('DROP POLICY IF EXISTS %I ON public.%I','ops_'||ops,tab),
 format('DROP POLICY IF EXISTS %I ON public.%I','team_'||ops,tab),
 format('DROP POLICY IF EXISTS %I ON public.%I','ops_'||reports,tab),
 format('DROP POLICY IF EXISTS %I ON public.%I','team_'||reports,tab),
 format('CREATE POLICY %I ON public.%I TO %I USING (%s) WITH CHECK (%s)',
     'ops_'||ops,tab,:'runtime_role',coalesce(shared,predicate),predicate),
 format('CREATE POLICY %I ON public.%I TO %I USING (%s) WITH CHECK (%s)',
     'team_'||reports,tab,:'reports_role',predicate,predicate)
FROM scopes,(SELECT substr(encode(sha256(convert_to(:'runtime_role','UTF8')),'hex'),1,40) AS ops,
                    substr(encode(sha256(convert_to(:'reports_role','UTF8')),'hex'),1,40) AS reports) names
ORDER BY tab
\gexec
\endif
COMMIT;
\set gj_split_applied true
