-- The part of each budget grant that the team has used. Expiry releases only the rest.
ALTER TABLE budget_grants ADD COLUMN spent bigint NOT NULL DEFAULT 0
    CHECK (spent BETWEEN 0 AND amount);
-- Only earlier grants keep a value here. Their use is charged so that their ceiling never rises.
ALTER TABLE budget_grants ALTER COLUMN spent_at_issue DROP NOT NULL,
    ALTER COLUMN spent_at_issue DROP DEFAULT;
UPDATE budget_grants SET spent=amount;
-- Keep the headroom that each live grant adds to the ones that end later. This follows the
-- previous ceiling: the greatest spending at issue plus all grants issued at or above it.
WITH live AS (
    SELECT g.organization,g.team,g.generation,g.ticket,g.amount,g.spent_at_issue,
        (coalesce(g.expires_at,'infinity'),g.ticket) AS ends,
        greatest(0,(SELECT coalesce(sum(units),0) FROM judge_usage u
                    WHERE (u.organization,u.team)=(g.organization,g.team)
                      AND to_char(u.day,'YYYY-MM')=g.month)
                   -(c.config->'teams'->g.team->>'monthly_micros')::bigint) AS used
    FROM budget_grants g JOIN judge_catalogs c USING (organization,generation)
    WHERE g.month=to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM')
      AND (g.expires_at IS NULL OR g.expires_at>clock_timestamp())
), headroom AS (
    SELECT g.*,greatest(0,(SELECT max(ceiling) FROM (
            SELECT i.spent_at_issue+sum(j.amount) AS ceiling
            FROM live i JOIN live j USING (organization,team,generation)
            WHERE (organization,team,generation)=(g.organization,g.team,g.generation)
              AND i.ends>=g.ends AND j.ends>=g.ends AND j.spent_at_issue>=i.spent_at_issue
            GROUP BY i.ticket,i.spent_at_issue
        ) floors)-g.used) AS total
    FROM live g
), shares AS (
    SELECT organization,ticket,total-lag(total,1,0::numeric) OVER (
        PARTITION BY organization,team,generation ORDER BY ends DESC
    ) AS unused FROM headroom
)
UPDATE budget_grants g SET spent=g.amount-least(g.amount,s.unused) FROM shares s
WHERE (g.organization,g.ticket)=(s.organization,s.ticket);
-- Services only count the use. Everything else about a grant stays history.
DROP TRIGGER history_guard ON budget_grants;
CREATE TRIGGER history_guard BEFORE UPDATE OF organization,ticket,team,generation,month,amount,
    delegate,created_at,expires_at,spent_at_issue OR DELETE OR TRUNCATE ON budget_grants
FOR EACH STATEMENT EXECUTE FUNCTION public.protect_history();
