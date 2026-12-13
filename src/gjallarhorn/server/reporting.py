"""Shared rollout status and bounded-cardinality team metrics."""

ROLLOUT = """
WITH latest AS (
    SELECT max(generation) AS target FROM revisions
    WHERE organization=%s AND team=%s
), org AS (
    SELECT coalesce(max(generation),0) AS baseline_target FROM baselines
    WHERE organization=%s
)
SELECT p.id,p.active,r.generation,r.last_report,v.revision,latest.target,
       r.signer,r.expires_at,
       coalesce(r.baseline_generation,0) AS baseline_generation,org.baseline_target,
       CASE WHEN NOT p.active THEN 'revoked'
            WHEN r.generation IS NULL THEN 'unreported'
            WHEN r.expires_at<=now() THEN 'expired'
            WHEN r.signer IS NULL THEN 'unverified'
            WHEN r.signer<>%s THEN 'old_key'
            WHEN r.generation<latest.target
              OR coalesce(r.baseline_generation,0)<org.baseline_target THEN 'behind'
            ELSE 'current' END AS status
FROM principals p CROSS JOIN latest CROSS JOIN org
LEFT JOIN device_reports r ON (r.organization,r.team,r.device)=(p.organization,p.team,p.id)
LEFT JOIN revisions v ON (v.organization,v.team,v.generation)=(r.organization,r.team,r.generation)
WHERE p.organization=%s AND p.team=%s AND p.kind='device'
"""


def devices(db, scope, public_key):
    return db.execute(ROLLOUT + " ORDER BY p.id", (*scope, scope[0], public_key, *scope)).fetchall()


def metrics(db, scope, public_key):
    # Use one statement so counts describe the same database snapshot.
    row = db.execute(
        f"""
        WITH fleet AS ({ROLLOUT}),
        recent AS (
            SELECT received_at, event->>'source' AS source, event->>'verdict' AS verdict,
                   event->>'response' AS response, event->>'mode' AS mode
            FROM audit_events
            WHERE organization=%s AND team=%s
              AND event IS NOT NULL
              AND received_at >= transaction_timestamp() - interval '24 hours'
        )
        SELECT transaction_timestamp() AS as_of,
               (SELECT jsonb_object_agg(status,total) FROM
                   (SELECT status, count(*) AS total FROM fleet GROUP BY status) counts) AS devices,
               count(*) AS events,
               count(*) FILTER (WHERE source='kiro_replay') AS kiro_replays,
               max(received_at) AS latest_receipt,
               count(*) FILTER (WHERE verdict='allow') AS allowed,
               count(*) FILTER (WHERE verdict='deny') AS denied,
               count(*) FILTER (WHERE verdict='review') AS reviews,
               count(*) FILTER (WHERE verdict='error') AS errors,
               count(*) FILTER (WHERE response='block') AS blocked,
               count(*) FILTER (WHERE response='continue') AS continued,
               count(*) FILTER (WHERE response='approve') AS approved,
               count(*) FILTER (WHERE verdict='deny' AND mode='observe') AS observed_denials
        FROM recent""",
        (*scope, scope[0], public_key, *scope, *scope),
    ).fetchone()
    counts = row["devices"] or {}
    return {
        "as_of": row["as_of"],
        "devices": {
            status: counts.get(status, 0)
            for status in (
                "current",
                "behind",
                "expired",
                "old_key",
                "unverified",
                "unreported",
                "revoked",
            )
        },
        "last_24h": {
            "events": row["events"],
            "kiro_replays": row["kiro_replays"],
            "latest_receipt": row["latest_receipt"],
            "verdicts": {
                "allow": row["allowed"],
                "deny": row["denied"],
                "review": row["reviews"],
                "error": row["errors"],
            },
            "responses": {
                "block": row["blocked"],
                "continue": row["continued"],
                "approve": row["approved"],
            },
            "observed_denials": row["observed_denials"],
        },
    }


def trace(db, scope, device, request_id):
    """Resolve the reported historical revisions even after a team has moved on."""
    return db.execute(
        """SELECT e.organization,e.team,e.device,e.received_at,e.event,
                  r.generation AS team_generation,r.author AS team_author,
                  r.created_at AS team_published_at,b.generation AS baseline_generation,
                  b.created_at AS baseline_published_at
           FROM audit_events e
           LEFT JOIN revisions r
             ON r.organization=e.organization AND r.team=e.team
             AND r.revision=e.event->>'revision'
           LEFT JOIN baselines b
             ON b.organization=e.organization AND b.revision=e.event->>'baseline_revision'
           WHERE e.organization=%s AND e.team=%s AND e.device=%s AND e.request_id=%s
             AND e.event IS NOT NULL""",
        (*scope, device, request_id),
    ).fetchone()


def history(db, scope):
    return db.execute(
        """SELECT generation,revision,author,created_at FROM revisions
           WHERE organization=%s AND team=%s ORDER BY generation DESC LIMIT 100""",
        scope,
    ).fetchall()


def events(db, scope):
    return db.execute(
        """SELECT organization,team,device,received_at,event FROM audit_events
           WHERE organization=%s AND team=%s AND event IS NOT NULL ORDER BY received_at DESC LIMIT 100""",
        scope,
    ).fetchall()
