-- The part of each budget grant that the team can no longer spend. Expiry releases only the
-- rest. For new grants this is their use. For earlier ones it follows from their previous limit.
ALTER TABLE budget_grants ADD COLUMN spent bigint NOT NULL DEFAULT 0
    CHECK (spent BETWEEN 0 AND amount);
-- Only earlier grants keep a value here. They are used in an order that never raises their ceiling.
ALTER TABLE budget_grants ALTER COLUMN spent_at_issue DROP NOT NULL,
    ALTER COLUMN spent_at_issue DROP DEFAULT;
UPDATE budget_grants SET spent=amount;
-- Keep the headroom that each live grant adds to the ones that end later. This follows the
-- previous ceiling: the greatest spending at issue plus all grants issued at or above it.
-- For two sets of grants, one issued after the other, the ceiling is the greater of the later
-- one and the earlier one plus the later total. Each round joins neighbors in the order of
-- issue, for every deadline at once.
WITH RECURSIVE live AS (
    SELECT g.organization,g.team,g.generation,g.ticket,g.amount,g.spent_at_issue,
        row_number() OVER (PARTITION BY g.organization,g.team,g.generation
            ORDER BY g.expires_at DESC NULLS FIRST,g.ticket COLLATE "C") AS place,
        row_number() OVER team-1 AS block,
        count(*) OVER (PARTITION BY g.organization,g.team,g.generation) AS blocks
    FROM budget_grants g
    WHERE g.month=to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM')
      AND (g.expires_at IS NULL OR g.expires_at>clock_timestamp())
    WINDOW team AS (PARTITION BY g.organization,g.team,g.generation
        ORDER BY g.spent_at_issue,g.ticket COLLATE "C")
), merged AS (
    SELECT organization,team,generation,ticket,place,block,blocks,
        amount::numeric AS total,(spent_at_issue+amount)::numeric AS ceiling
    FROM live
    UNION ALL
    SELECT organization,team,generation,ticket,place,block/2,(blocks+1)/2,
        coalesce(earlier_total,0)+coalesce(later_total,0),
        greatest(earlier_ceiling+coalesce(later_total,0),later_ceiling)
    FROM (
        SELECT m.*,
            max(total) FILTER (WHERE block%2=0) OVER pair AS earlier_total,
            max(ceiling) FILTER (WHERE block%2=0) OVER pair AS earlier_ceiling,
            max(total) FILTER (WHERE block%2=1) OVER pair AS later_total,
            max(ceiling) FILTER (WHERE block%2=1) OVER pair AS later_ceiling
        FROM merged m WHERE blocks>1
        WINDOW pair AS (PARTITION BY organization,team,generation,block/2 ORDER BY place)
    ) pairs
), used AS (
    SELECT organization,team,sum(units) AS units FROM judge_usage
    WHERE to_char(day,'YYYY-MM')=to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM')
    GROUP BY organization,team
), headroom AS (
    SELECT m.*,greatest(0,m.ceiling-greatest(0,coalesce(u.units,0)
        -(c.config->'teams'->m.team->>'monthly_micros')::bigint)) AS free
    FROM merged m
    JOIN judge_catalogs c ON (c.organization,c.generation)=(m.organization,m.generation)
    LEFT JOIN used u ON (u.organization,u.team)=(m.organization,m.team)
    WHERE m.blocks=1
), shares AS (
    SELECT organization,ticket,free-lag(free,1,0::numeric) OVER (
        PARTITION BY organization,team,generation ORDER BY place
    ) AS unused FROM headroom
)
UPDATE budget_grants g SET spent=g.amount-least(g.amount,s.unused) FROM shares s
WHERE (g.organization,g.ticket)=(s.organization,s.ticket);
-- Services only count the use. Everything else about a grant stays history.
DROP TRIGGER history_guard ON budget_grants;
CREATE TRIGGER history_guard BEFORE UPDATE OF organization,ticket,team,generation,month,amount,
    delegate,created_at,expires_at,spent_at_issue OR DELETE OR TRUNCATE ON budget_grants
FOR EACH STATEMENT EXECUTE FUNCTION public.protect_history();
