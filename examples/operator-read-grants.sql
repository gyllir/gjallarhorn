-- Read-only operator logins for reports and exports. Run as the owner, before
-- or after the runtime grants. Supply learning_role, export_role or both.
-- Each login reads all organizations. Use it on a trusted operator host only.
\set ON_ERROR_STOP on
BEGIN;
\if :{?learning_role}
GRANT USAGE ON SCHEMA public TO :"learning_role";
GRANT SELECT ON public.organizations, public.audit_events, public.report_subjects,
    public.report_thresholds TO :"learning_role";
\else
  \set learning_role ''
\endif
\if :{?export_role}
GRANT USAGE ON SCHEMA public TO :"export_role";
GRANT SELECT ON public.teams, public.audit_events TO :"export_role";
\else
  \set export_role ''
\endif
-- Row security hides every row from a login without a policy.
WITH access(login,tab) AS (
 SELECT :'learning_role',unnest(ARRAY['organizations','audit_events','report_subjects','report_thresholds'])
 UNION SELECT :'export_role',unnest(ARRAY['teams','audit_events'])
), named AS (
 SELECT *,'read_'||substr(encode(sha256(convert_to(login,'UTF8')),'hex'),1,40) AS policy
 FROM access WHERE login<>''
)
SELECT format('DROP POLICY IF EXISTS %I ON public.%I',policy,tab),
 format('CREATE POLICY %I ON public.%I FOR SELECT TO %I USING (true)',policy,tab,login)
FROM named ORDER BY login,tab
\gexec
COMMIT;
