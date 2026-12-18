-- Run with psql as the operator in a dedicated pilot database.
-- The target login must already exist and have no inherited privileges.
\set ON_ERROR_STOP on
BEGIN;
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
COMMIT;
