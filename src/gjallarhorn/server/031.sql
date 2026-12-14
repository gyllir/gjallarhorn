-- Ingestion may compare an exact candidate but cannot read the stored event.
CREATE FUNCTION public.receipt_matches(text,text,text,uuid,jsonb)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog AS $$
 SELECT EXISTS (SELECT 1 FROM public.audit_events
   WHERE organization=$1 AND team=$2 AND device=$3 AND request_id=$4 AND event=$5)
$$;
CREATE FUNCTION public.challenge_matches(text,text,text,uuid,text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog AS $$
 SELECT EXISTS (SELECT 1 FROM public.audit_events
   WHERE organization=$1 AND team=$2 AND device=$3 AND request_id=$4
   AND event->'confirmation'->>'challenge'=$5)
$$;
REVOKE ALL ON FUNCTION public.receipt_matches(text,text,text,uuid,jsonb),
    public.challenge_matches(text,text,text,uuid,text) FROM PUBLIC;
