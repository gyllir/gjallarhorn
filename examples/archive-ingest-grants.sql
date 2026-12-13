-- Optional. Use a dedicated API runtime without inherited table privileges.
\set ON_ERROR_STOP on
BEGIN;
GRANT INSERT (organization,team,device,request_id,challenge,sealed)
    ON public.decision_archives TO :"runtime_role";
GRANT SELECT (organization,team,device,request_id,fingerprint)
    ON public.decision_archives TO :"runtime_role";
COMMIT;
