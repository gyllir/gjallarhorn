# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Shared rollout status and bounded-cardinality team metrics."""

# Same full-team targets as memberships.active. Scoped readers that
# cannot inspect another team's revision must not certify its freshness.
PEER_TARGET = """
LEFT JOIN LATERAL (
    SELECT ARRAY(
        SELECT (SELECT v.generation FROM revisions v
                LEFT JOIN limited_revisions l USING (organization,team,generation)
                WHERE v.organization=m.organization AND v.team=m.peer AND l.devices IS NULL
                ORDER BY v.generation DESC LIMIT 1)
        FROM device_layers m
        WHERE (m.organization,m.team,m.device)=(p.organization,p.team,p.id)
        ORDER BY m.peer COLLATE "C"
    ) AS generations
) peer ON true
"""

# Exact report times show when a person works. The status covers expiry.
REPORT_DAY = "date_trunc('day',r.last_report,'UTC') AS last_report"

ROLLOUT = f"""
WITH latest AS (
    SELECT max(generation) AS target FROM revisions
    WHERE organization=%s AND team=%s
), org AS (
    SELECT coalesce(max(generation),0) AS baseline_target FROM baselines
    WHERE organization=%s
)
SELECT p.id,p.active,r.generation,{REPORT_DAY},v.revision,
       CASE WHEN c.id IS NULL OR p.id=ANY(c.devices)
            THEN latest.target ELSE latest.target-1 END AS target,
       r.signer,
       coalesce(r.baseline_generation,0) AS baseline_generation,org.baseline_target,
       CASE WHEN NOT p.active THEN 'revoked'
            WHEN r.generation IS NULL THEN 'unreported'
            WHEN r.expires_at<=now() THEN 'expired'
            WHEN r.signer IS NULL THEN 'unverified'
            WHEN r.signer<>%s THEN 'old_key'
            WHEN array_position(peer.generations,NULL) IS NOT NULL THEN 'unverified'
            WHEN r.peer_generations<>peer.generations OR r.generation<>CASE WHEN c.id IS NULL OR p.id=ANY(c.devices)
                                      THEN latest.target ELSE latest.target-1 END
              OR coalesce(r.baseline_generation,0)<org.baseline_target THEN 'behind'
            ELSE 'current' END AS status
FROM principals p CROSS JOIN latest CROSS JOIN org
{PEER_TARGET}
LEFT JOIN active_canaries c ON (c.organization,c.team,c.generation)=(p.organization,p.team,latest.target)
LEFT JOIN device_reports r ON (r.organization,r.team,r.device)=(p.organization,p.team,p.id)
LEFT JOIN revisions v ON (v.organization,v.team,v.generation)=(r.organization,r.team,r.generation)
WHERE p.organization=%s AND p.team=%s AND p.kind='device'
"""


def devices(db, scope, public_key):
    rows = db.execute(ROLLOUT + " ORDER BY p.id", (*scope, scope[0], public_key, *scope)).fetchall()
    agents = {
        r["device"]: r["registration"]
        for r in db.execute(
            "SELECT device,registration FROM agent_registrations WHERE organization=%s AND team=%s",
            scope,
        )
    }
    for row in rows:
        if row["id"] in agents:
            row["agent"] = agents[row["id"]]
    return rows


def metrics(db, scope, public_key):
    """Release one complete UTC day or no decision statistics at all."""
    from .learning import _minimum

    minimum = _minimum(db, scope[0])
    boundary = db.execute(
        "SELECT date_trunc('day',transaction_timestamp(),'UTC') AS stamp"
    ).fetchone()["stamp"]
    report, smallest = _measure(db, scope, public_key, boundary)
    report["minimum_people"] = minimum
    if smallest < minimum:
        report["last_24h"] = {
            "suppressed": True,
            "events": None,
            "hours": [None] * 24,
            "verdicts": None,
        }
    else:
        report["last_24h"].pop("latest_receipt")
    return report


def _measure(db, scope, public_key, boundary):
    from .learning import _minimum

    # Use one statement so counts describe the same database snapshot.
    row = db.execute(
        f"""
        WITH fleet AS ({ROLLOUT}), boundary AS (SELECT %s::timestamptz AS stamp),
        recent AS (
            SELECT received_at,subject, event->>'action_class' AS class, event->>'source' AS source, event->>'verdict' AS verdict,
                   event->>'response' AS response, event->>'mode' AS mode,
                   event->>'reason' AS reason,event->>'judge_delay' AS judge_delay,
                   event->'advice'->>'status' AS advice,event->>'denial_explanation' AS explanation,
                   event->'confirmation'->>'outcome' AS answer,
                   event->'confirmation'->>'count' AS steps
            FROM audit_events LEFT JOIN report_subjects USING(organization,team,device), boundary
            WHERE organization=%s AND team=%s
              AND event IS NOT NULL
              AND received_at >= stamp - interval '24 hours'
              AND received_at < stamp
        ), hourly AS (
            SELECT least(23, floor(extract(epoch FROM (SELECT stamp FROM boundary)-received_at-interval '1 microsecond')/3600)::int) AS age,
                   count(*) AS total,count(*) FILTER (WHERE response='block') AS blocked
            FROM recent GROUP BY 1
        )
        SELECT (SELECT stamp FROM boundary) AS as_of,
               (SELECT coalesce(min(people),0) FROM (
                   SELECT CASE WHEN bool_and(subject IS NOT NULL)
                     THEN count(DISTINCT subject) ELSE 0 END AS people
                   FROM recent GROUP BY date_trunc('hour',received_at,'UTC'),class,source,verdict,
                   response,mode,reason,judge_delay,advice,explanation,answer,steps
               ) cells) AS smallest,
               (SELECT min(people) FROM (
                   SELECT CASE WHEN bool_and(subject IS NOT NULL)
                     THEN count(DISTINCT subject) ELSE 0 END AS people
                   FROM recent GROUP BY (verdict='error')
               ) error_cells) AS error_minimum,
               (SELECT jsonb_agg(jsonb_build_object('total',coalesce(h.total,0),
                     'blocked',coalesce(h.blocked,0)) ORDER BY n DESC)
                FROM generate_series(0,23) n LEFT JOIN hourly h ON h.age=n) AS hours,
               (SELECT jsonb_object_agg(status,total) FROM
                   (SELECT status, count(*) AS total FROM fleet GROUP BY status) counts) AS devices,
               count(*) AS events,
               count(explanation) AS explanations,
               count(*) FILTER(WHERE explanation='available') AS explained,
               count(judge_delay) AS measured,
               count(*) FILTER (WHERE judge_delay='at_least_3s') AS slow,
               count(*) FILTER (WHERE advice IN ('ok','cached')) AS assessed,
               count(*) FILTER (WHERE advice IS NOT NULL AND advice NOT IN ('ok','cached')) AS fallback,
               count(*) FILTER (WHERE reason='judge_escalation') AS escalations,
               count(*) FILTER (WHERE answer='confirmed') AS confirmed,
               count(*) FILTER (WHERE answer='confirmed' AND steps='2') AS exceptions,
               count(*) FILTER (WHERE answer='declined') AS declined,
               count(*) FILTER (WHERE answer='unavailable') AS unavailable,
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
        (*scope, scope[0], public_key, *scope, boundary, *scope),
    ).fetchone()
    counts = row["devices"] or {}
    return {
        "as_of": row["as_of"],
        "error_rate_pct": round(100 * row["errors"] / row["events"])
        if row["events"] and (row["error_minimum"] or 0) >= _minimum(db, scope[0])
        else None,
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
            "denial_explanations": {
                "requested": row["explanations"],
                "available": row["explained"],
            },
            "judge_timing": {"measured": row["measured"], "at_least_3s": row["slow"]},
            "review_activity": {
                key: row[key]
                for key in (
                    "assessed",
                    "fallback",
                    "escalations",
                    "confirmed",
                    "exceptions",
                    "declined",
                    "unavailable",
                )
            },
            "hours": row["hours"],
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
    }, row["smallest"]


def trace(db, scope, device, request_id):
    """Resolve the reported historical revisions even after a team has moved on."""
    return db.execute(
        """SELECT e.organization,e.team,e.device,e.received_at,e.superseded_by,e.event - 'incident' - 'action_class' - 'confirmation' - 'chain' AS event,
                  r.generation AS team_generation,r.author AS team_author,pr.reviewer AS team_reviewer,
                  r.created_at AS team_published_at,b.generation AS baseline_generation,
                  b.created_at AS baseline_published_at
           FROM audit_events e
           LEFT JOIN revisions r
             ON r.organization=e.organization AND r.team=e.team
             AND r.revision=e.event->>'revision'
           LEFT JOIN policy_reviews pr
             ON (pr.organization,pr.team,pr.generation)=(r.organization,r.team,r.generation)
           LEFT JOIN baselines b
             ON b.organization=e.organization AND b.revision=e.event->>'baseline_revision'
           WHERE e.organization=%s AND e.team=%s AND e.device=%s AND e.request_id=%s
             AND e.event IS NOT NULL""",
        (*scope, device, request_id),
    ).fetchone()


def history(db, scope):
    return db.execute(
        """SELECT v.generation,v.revision,v.author,v.created_at,r.reviewer,
                  CASE WHEN c.id IS NOT NULL THEN coalesce(d.decision,'testing') END AS rollout,
                  d.actor AS rollout_actor,d.created_at AS rollout_decided_at
           FROM revisions v LEFT JOIN policy_reviews r USING (organization,team,generation)
           LEFT JOIN canary_rollouts c USING(organization,team,generation)
           LEFT JOIN canary_decisions d USING(organization,team,generation)
           WHERE v.organization=%s AND v.team=%s ORDER BY v.generation DESC LIMIT 100""",
        scope,
    ).fetchall()


def events(db, scope):
    return db.execute(
        """SELECT organization,team,device,received_at,event - 'incident' - 'action_class' - 'confirmation' - 'chain' AS event FROM audit_events
           WHERE organization=%s AND team=%s AND event IS NOT NULL ORDER BY received_at DESC LIMIT 100""",
        scope,
    ).fetchall()


def search(db, scope, filters, cursor):
    """Keyset page in receipt order. Equal timestamps remain deterministic."""
    clauses = ["organization=%s", "team=%s", "event IS NOT NULL"]
    values = list(scope)
    for name in ("device", "verdict", "kind", "rule_id", "response", "mode"):
        if filters.get(name):
            clauses.append("device=%s" if name == "device" else f"event->>'{name}'=%s")
            values.append(filters[name])
    if cursor:
        clauses.append("(received_at,device,request_id) < (%s,%s,%s)")
        values.extend(cursor)
    rows = db.execute(
        f"""SELECT organization,team,device,received_at,event - 'incident' - 'action_class' - 'confirmation' - 'chain' AS event
        FROM audit_events WHERE {" AND ".join(clauses)}
        ORDER BY received_at DESC,device DESC,request_id DESC LIMIT 51""",
        values,
    ).fetchall()
    after = None
    if len(rows) > 50:
        last = rows[49]
        after = {
            "before": last["received_at"],
            "last_device": last["device"],
            "last_id": last["event"]["request_id"],
        }
    return {"rows": rows[:50], "after": after}


def attach_guidance(db, scope, records, allowed):
    """Resolve approved text using historical policy scope, never client-supplied prose."""
    from ..layers import intersect
    from ..policy import Policy
    from .memberships import names

    for org in (True, False):
        grouped: dict = {}
        for row in records:
            event = row["event"]
            if event["reason"] not in (
                ("organization_deny",) if org else ("matched", "review_rule")
            ):
                continue
            rev = event["baseline_revision" if org else "revision"]
            grouped.setdefault(rev, []).append(row)
        if not grouped:
            continue
        rows = db.execute(
            "SELECT revision,policy FROM baselines WHERE organization=%s AND revision=ANY(%s)"
            if org
            else "SELECT revision,policy FROM revisions WHERE organization=%s AND team=%s AND revision=ANY(%s)",
            (scope[0], list(grouped)) if org else (*scope, list(grouped)),
        )
        for item in rows:
            policy = Policy.parse(item["policy"].encode(), deny_only=org)
            for record in grouped[item["revision"]]:
                event = record["event"]
                rule_id = event["rule_id"]
                if info := policy.guidance_for(rule_id):
                    record["guidance"] = info
                if (
                    not allowed
                    or org
                    or not event.get("peer_generations")
                    or not rule_id.startswith("peer-")
                ):
                    continue
                peers = names(db, scope, record["device"])
                for name, generation in zip(peers, event["peer_generations"], strict=True):
                    if name not in allowed:
                        continue
                    row = db.execute(
                        """SELECT policy,author FROM revisions
                        WHERE organization=%s AND team=%s AND generation=%s""",
                        (scope[0], name, generation),
                    ).fetchone()
                    if not row:
                        continue
                    peer = Policy.parse(row["policy"].encode())
                    layer = intersect(policy, [(name, generation, peer)]).layers[1]
                    if any(rule.id == rule_id for rule in layer.rules):
                        record.update(
                            rule_team=name, rule_generation=generation, rule_author=row["author"]
                        )
                        if info := layer.guidance_for(rule_id):
                            record["guidance"] = info
                        break
