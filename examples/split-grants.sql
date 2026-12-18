-- Run after runtime-grants.sql. Use fresh roles without inherited rights.
\set ON_ERROR_STOP on
BEGIN;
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
COMMIT;
