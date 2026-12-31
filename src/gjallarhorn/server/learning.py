# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Release only population-level review candidates to policy maintainers."""

import psycopg

from ..action_class import CLASSES
from ..policy import label


def _minimum(db, org):
    from psycopg.rows import tuple_row

    with db.cursor(row_factory=tuple_row) as cursor:
        row = cursor.execute(
            "SELECT minimum FROM report_thresholds WHERE organization=%s", (org,)
        ).fetchone()
        return row[0] if row else 5


# Observe mode lets an action continue except after some errors, for example with a mode
# below the required minimum. Such a stop counts like any other. gj_org_signals in
# examples/runtime-grants.sql repeats this condition.
_COUNTED = """(event->>'mode'<>'observe' OR event->>'response'='block')
        AND event->>'source'<>'kiro_replay'"""

# Team metrics can be subtracted from organization totals. Count a residual
# pool only when it independently reaches the threshold for the same day
# and outcome. Keep ineligible rows for the unanimity check on suggestions.
_LEARNING_CELLS = f"""
WITH raw AS (
    SELECT team,subject,event,(received_at AT TIME ZONE 'UTC')::date AS day,
        event->>'action_class' AS class,event->>'verdict' AS verdict,
        event->>'response' AS response,event->'confirmation'->>'outcome' AS answer,
        event->>'reason' AS reason
    FROM audit_events JOIN report_subjects USING(organization,team,device)
    WHERE organization=%s AND received_at >= %s AND received_at < %s
        AND event->>'verdict' IN ('deny','review','error')
        AND {_COUNTED}
), named AS (
    -- Never pool a team that could be displayed at the minimum supported setting.
    -- Rows without a class are never displayed. They only count for unanimity.
    SELECT day,team FROM raw WHERE class IS NOT NULL GROUP BY day,team HAVING count(DISTINCT subject) >= 5
), classified AS (
    SELECT r.*,jsonb_build_array(r.day,n.team,r.class,r.verdict,r.response,r.answer,r.reason) AS cell
    FROM raw r LEFT JOIN named n USING(day,team)
), eligible AS (
    SELECT cell FROM classified WHERE class IS NOT NULL GROUP BY cell HAVING count(DISTINCT subject) >= %s
), marked AS (
    SELECT c.*,e.cell IS NOT NULL AS visible FROM classified c LEFT JOIN eligible e USING(cell)
)
"""


def _period(org, end, hours, minimum):
    from datetime import UTC, timedelta

    end = end.astimezone(UTC)
    return org, end - timedelta(hours=hours), end, minimum


def _yesterday(db, org, minimum):
    end = db.execute("SELECT date_trunc('day',transaction_timestamp(),'UTC')").fetchone()[0]
    return _period(org, end, 24, minimum)


def report(dsn: str, org: str) -> dict:
    with psycopg.connect(dsn) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        if not db.execute("SELECT 1 FROM organizations WHERE id=%s", (label(org),)).fetchone():
            raise ValueError("Unknown organization")
        minimum = _minimum(db, org)
        rows = db.execute(
            _LEARNING_CELLS
            + """
            SELECT class,verdict,response,count(*) FROM marked WHERE visible
            GROUP BY 1,2,3 ORDER BY count(*) DESC,1,2,3""",
            _yesterday(db, org, minimum),
        )
        known = {name for names in CLASSES.values() for name in names} | {"unparsed"}
        groups = [
            {"action_class": name, "verdict": verdict, "response": response, "attempts": count}
            for name, verdict, response, count in rows
            if name in known and response in ("block", "continue")
        ]
    return {"minimum_people_per_group": minimum, "groups": groups}


def proposals(dsn: str, org: str) -> dict:
    """Only unanimous explicit outcomes can nominate a change. No automatic application."""
    from ..action_class import LITERALS
    from ..catalog import CATALOG

    names = {v: k for k, v in LITERALS.items()}
    candidates = []
    with psycopg.connect(dsn) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        if not db.execute("SELECT 1 FROM organizations WHERE id=%s", (label(org),)).fetchone():
            raise ValueError("Unknown organization")
        minimum = _minimum(db, org)
        rows = db.execute(
            _LEARNING_CELLS
            + """, votes AS (
            SELECT visible,subject,CASE WHEN reason='class_rule' THEN event->>'rule_id'
            ELSE class END AS class,answer
            FROM marked WHERE verdict IN ('review','deny')
            AND (reason IN ('no_match','judge_review','judge_escalation','judge_outage','review_rule','class_rule','matched')
                OR (reason='unclassified' AND verdict='review')
                -- An exceptional review can only object.
                OR (reason IN ('split_required','unclassified') AND answer='declined'))
            AND answer IN ('confirmed','declined')
        )
        SELECT class,min(answer),count(*) FROM votes
        GROUP BY class HAVING bool_and(visible) AND min(answer)=max(answer)
            AND count(DISTINCT subject) >= %s
        ORDER BY class""",
            (*_yesterday(db, org, minimum), minimum),
        )
        for name, answer, count in rows:
            if name in names:
                # The human must still supply an exact working-directory scope and test cases.
                suggestion: dict = {
                    "argv": names[name].split(),
                    "effect": "allow" if answer == "confirmed" else "deny",
                }
            elif name in CATALOG and answer == "declined":
                suggestion = {"classes": {name: "deny"}}
            elif name in CATALOG:
                suggestion = {"class": name, "request": "collect_scoped_examples"}
            else:
                continue
            candidates.append(
                {
                    "action_class": name,
                    "decisions": count,
                    "outcome": answer,
                    "candidate": suggestion,
                }
            )
    return {
        "minimum_people_per_group": minimum,
        "requires_review": True,
        "proposals": candidates,
    }


def overview(dsn: str, org: str) -> dict:
    """One UTC snapshot. Apply one threshold to the common partition before aggregation."""
    with psycopg.connect(dsn) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        row = db.execute(
            "SELECT date_bin(interval '168 hours', transaction_timestamp(), timestamptz '2026-01-01 00:00:00+00') FROM organizations WHERE id=%s",
            (label(org),),
        ).fetchone()
        if not row:
            raise ValueError("Unknown organization")
        minimum = _minimum(db, org)
        rows = db.execute(
            _LEARNING_CELLS
            + """, shown AS (
                SELECT day,class,verdict,response,answer,reason='judge_escalation' AS escalated,
                       count(*) AS attempts
                FROM marked WHERE visible
                GROUP BY 1,2,3,4,5,6
            )
            SELECT day,class,verdict,response,answer,escalated,sum(attempts)::bigint AS attempts
            FROM shown
            GROUP BY GROUPING SETS ((day,response),(class,verdict,response),(class,answer),(escalated))
            ORDER BY day DESC NULLS LAST,attempts DESC,class,verdict,response,answer""",
            _period(org, row[0], 168, minimum),
        )
        known = {name for names in CLASSES.values() for name in names} | {"unparsed"}
        decisions = []
        answers = []
        days = []
        escalations = None
        for day, name, verdict, response, answer, escalated, total in rows:
            if day and response in ("block", "continue"):
                days.append((day.isoformat(), response, total))
            elif (
                name in known
                and verdict in ("review", "deny", "error")
                and response in ("block", "continue")
            ):
                decisions.append((name, verdict, response, total))
            elif name in known and answer in ("confirmed", "declined", "unavailable"):
                answers.append((name, answer, total))
            elif escalated is True:
                escalations = total
        return {
            "as_of": row[0].isoformat(),
            "days": days,
            "decisions": decisions,
            "answers": answers,
            "escalations": escalations,
            "minimum": minimum,
        }


def scoped_example(dsn: str, org: str, action_class: str, cwd: str) -> dict:
    """Suggest one literal and its boundaries. No mutation or new policy revision."""
    from ..action_class import LITERALS
    from ..actions import Bash

    label(action_class)
    command = next((key for key, value in LITERALS.items() if value == action_class), None)
    directory = Bash(command, cwd).cwd if command else None
    if not command or not directory or directory.endswith("/"):
        raise ValueError("Choose a known literal and a specific work directory")
    data = proposals(dsn, org)
    match = next(
        (
            item
            for item in data["proposals"]
            if item["action_class"] == action_class and item["outcome"] == "confirmed"
        ),
        None,
    )
    if not match or match["candidate"] != {"argv": command.split(), "effect": "allow"}:
        raise ValueError("No matching unanimous literal candidate")
    rule = {"id": "local-" + action_class, "effect": "allow", "argv": command.split(), "cwd": cwd}
    checks = []
    for suffix, text, directory in (
        ("exact", command, cwd),
        ("missing", command, None),
        ("nested", command, cwd + "/subdirectory"),
        ("chain", command + " && pwd", cwd),
    ):
        action = {"kind": "shell.exec", "command": text}
        if directory is not None:
            action["cwd"] = directory
        checks.append(
            {
                "id": action_class + "-" + suffix,
                "action": action,
                "expected": "allow" if suffix == "exact" else "review",
            }
        )
    return {"requires_review": True, "decisions": match["decisions"], "rule": rule, "cases": checks}


def intelligence(db, org: str, team: str | None = None) -> dict:
    """One bounded receipt window. Never infer a human answer from a host response."""
    from ..action_class import LITERALS

    stamp = db.execute(
        "SELECT date_bin(interval '720 hours', transaction_timestamp(), timestamptz '2026-01-01 00:00:00+00') AS stamp FROM organizations WHERE id=%s",
        (label(org),),
    ).fetchone()
    if not stamp:
        raise ValueError("Unknown organization")
    minimum = _minimum(db, org)
    rows = db.execute(
        f"""WITH recent AS (
            SELECT team,subject,event->>'action_class' AS class,event->>'verdict' AS verdict,
                   event->>'reason' AS reason,event->'confirmation'->>'outcome' AS answer,
                   -- The event names only the home team's revision. See layers.intersect.
                   CASE WHEN event ? 'peer_generations' AND event->>'rule_id' ~ '^peer-[0-9a-f]{{32}}$'
                        THEN NULL ELSE event->>'revision' END AS revision,
                   event->>'rule_id' AS rule,
                   event->'advice'->>'verdict' AS advice
            FROM audit_events JOIN report_subjects USING(organization,team,device)
            WHERE organization=%s AND (%s::text IS NULL OR team=%s)
              AND received_at >= date_bin(interval '720 hours', transaction_timestamp(), timestamptz '2026-01-01 00:00:00+00') - interval '720 hours'
              AND received_at < date_bin(interval '720 hours', transaction_timestamp(), timestamptz '2026-01-01 00:00:00+00')
              AND {_COUNTED}
              AND event->>'verdict' IN ('review','deny','error')
        ), named AS (
            SELECT team FROM recent GROUP BY team HAVING count(DISTINCT subject) >= %s
        ), pooled AS (
            SELECT n.team,subject,class,verdict,reason,answer,advice,
                   CASE WHEN n.team IS NOT NULL THEN revision END AS revision,
                   CASE WHEN n.team IS NOT NULL THEN rule END AS rule
            FROM recent r LEFT JOIN named n ON n.team=r.team
        ), eligible AS (
            SELECT team,class,verdict,reason,answer,revision,rule,advice,count(*) AS attempts
            FROM pooled
            GROUP BY team,class,verdict,reason,answer,revision,rule,advice
            HAVING count(DISTINCT subject) >= %s
        ), cells AS (
            SELECT r.attempts,c.*
            FROM eligible r CROSS JOIN LATERAL (VALUES
                ('actions',class,verdict,reason,coalesce(answer,'unanswered')),
                ('rules',rule,revision,reason,verdict),
                ('teams',class,team,verdict,answer),
                ('judge',advice,verdict,reason,answer)
            ) c(section,name,detail,basis,outcome)
            WHERE name IS NOT NULL AND outcome IS NOT NULL AND (
                section='actions' OR
                (section='judge' AND answer IN ('confirmed','declined')) OR
                (section='teams' AND team IS NOT NULL AND %s::boolean AND answer IN ('confirmed','declined')) OR
                (section='rules' AND NOT %s::boolean AND reason IN ('review_rule','class_rule','matched'))
            )
        ), visible AS (
            SELECT section,name,detail,basis,outcome,sum(attempts)::bigint AS attempts
            FROM cells GROUP BY section,name,detail,basis,outcome
        ), ranked AS (
            SELECT *,row_number() OVER (PARTITION BY section ORDER BY attempts DESC,name,detail,basis,outcome) AS pos
            FROM visible
        ) SELECT * FROM ranked WHERE pos<=101 ORDER BY section,pos""",
        (org, team, team, minimum, minimum, team is None, team is None),
    ).fetchall()
    known = {name for names in CLASSES.values() for name in names} | {"unparsed"}
    buckets: dict[str, list[dict]] = {k: [] for k in ("actions", "rules", "teams", "judge")}
    truncated = []
    for row in rows:
        section = row.pop("section")
        if row.pop("pos") > 100:
            truncated.append(section)
            continue
        if section in ("actions", "teams") and row["name"] not in known:
            continue
        buckets[section].append(row)
    # Check unanimity before suppression. One dissent, denial or missing answer
    # must prevent a draft even when that cell is too small to display.
    votes = db.execute(
        f"""SELECT event->>'action_class' AS name,count(*) AS attempts FROM audit_events JOIN report_subjects USING(organization,team,device)
        WHERE organization=%s AND (%s::text IS NULL OR team=%s)
        AND received_at >= date_bin(interval '720 hours', transaction_timestamp(), timestamptz '2026-01-01 00:00:00+00') - interval '720 hours'
              AND received_at < date_bin(interval '720 hours', transaction_timestamp(), timestamptz '2026-01-01 00:00:00+00')
        AND {_COUNTED}
        AND event->>'verdict' IN ('review','deny','error')
        GROUP BY 1 HAVING count(DISTINCT subject) >= %s
        AND bool_and(coalesce(event->>'verdict'='review' AND event->>'reason' IN ('no_match','judge_review')
            AND event->'confirmation'->>'outcome'='confirmed',false))
        ORDER BY attempts DESC,name""",
        (org, team, team, minimum),
    ).fetchall()
    commands = {v: k for k, v in LITERALS.items()}
    # Only show draft counts that can already be read from visible action rows.
    totals: dict[str, int] = {}
    for item in buckets["actions"]:
        totals[item["name"]] = totals.get(item["name"], 0) + item["attempts"]
    drafts = [
        dict(row, command=commands[row["name"]])
        for row in votes
        if row["name"] in commands and totals.get(row["name"]) == row["attempts"]
    ]
    return {
        "as_of": stamp["stamp"].isoformat(),
        "days": 30,
        "minimum": minimum,
        "truncated": truncated,
        "drafts": drafts,
        **buckets,
    }


def organization_intelligence(dsn: str, org: str) -> dict:
    from psycopg.rows import dict_row

    with psycopg.connect(dsn, row_factory=dict_row) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        return intelligence(db, org)


def closed_signals(db, org: str, team: str | None = None, *, aggregate_views=False) -> dict:
    """Fixed disjoint windows and a single population threshold per signal."""
    end = db.execute(
        """SELECT date_bin(interval '720 hours',transaction_timestamp(),
                        timestamptz '2026-01-01 00:00:00+00') AS boundary
                        FROM organizations WHERE id=%s""",
        (label(org),),
    ).fetchone()
    if not end:
        raise ValueError("Unknown organization")
    stamp = end["boundary"]
    minimum = _minimum(db, org)
    if aggregate_views:
        rows = db.execute(
            """SELECT name,detail,basis,outcome FROM public.gj_org_signals
               WHERE organization=%s ORDER BY 1,2,3,4 LIMIT 101""",
            (org,),
        ).fetchall()
        sizes = _percentages(
            db.execute(
                "SELECT band,attempts FROM public.gj_org_lengths WHERE organization=%s", (org,)
            ).fetchall()
        )
    else:
        sizes = length_estimates(db, org, stamp, minimum) if team is None else []
        rows = _signal_rows(db, org, team, stamp, minimum)
    known = {name for names in CLASSES.values() for name in names} | {"unparsed"}
    return {
        "length_estimates": sizes,
        "as_of": stamp.isoformat(),
        "days": 30,
        "minimum": minimum,
        "closed": True,
        "actions": [r for r in rows[:100] if r["name"] in known],
        "teams": [],
        "rules": [],
        "judge": [],
        "drafts": [],
        "truncated": ["actions"] if len(rows) > 100 else [],
    }


def _signal_rows(db, org, team, stamp, minimum):
    return db.execute(
        f"""SELECT event->>'action_class' AS name,event->>'verdict' AS detail,
          event->>'reason' AS basis,coalesce(event->'confirmation'->>'outcome','unanswered') AS outcome
        FROM audit_events JOIN report_subjects USING(organization,team,device)
        WHERE organization=%s AND (%s::text IS NULL OR team=%s)
          AND received_at >= %s::timestamptz - interval '720 hours' AND received_at < %s
          AND {_COUNTED}
          AND event->>'verdict' IN ('review','deny','error') AND event->>'action_class' IS NOT NULL
        GROUP BY 1,2,3,4 HAVING count(DISTINCT subject)>=%s
        ORDER BY 1,2,3,4 LIMIT 101""",
        (org, team, team, stamp, stamp, minimum),
    ).fetchall()


def length_estimates(db, org, end, minimum):
    """One closed org window. Suppress every estimate if any populated cell is small."""
    rows = db.execute(
        """SELECT event->>'length_band' AS band, count(*) AS attempts,
          count(DISTINCT subject) AS people
        FROM audit_events JOIN report_subjects USING(organization,team,device)
        WHERE organization=%s AND event->>'kind'='shell.exec'
          AND event->>'source'<>'kiro_replay' AND event->>'length_band' IS NOT NULL
          AND received_at >= %s::timestamptz - interval '720 hours' AND received_at < %s
        GROUP BY 1""",
        (org, end, end),
    ).fetchall()
    if not rows or any(row["people"] < minimum for row in rows):
        return []
    return _percentages(rows)


def _percentages(rows):
    if not rows:
        return []
    bins = {r["band"]: r["attempts"] for r in rows}
    total = sum(bins.values())
    result = []
    for limit, band in ((256, "short"), (512, "medium"), (1024, "long")):
        bins.pop(band, None)
        result.append({"limit": limit, "above_percent": round(100 * sum(bins.values()) / total)})
    return result
