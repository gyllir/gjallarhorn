"""Release only population-level review candidates to policy maintainers."""

import psycopg

from ..action_class import CLASSES
from ..policy import label

MIN_DEVICES = 3


def report(dsn: str, org: str) -> dict:
    with psycopg.connect(dsn) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        if not db.execute("SELECT 1 FROM organizations WHERE id=%s", (label(org),)).fetchone():
            raise ValueError("Unknown organization")
        rows = db.execute(
            """SELECT event->>'action_class',event->>'verdict',event->>'response',count(*)
            FROM audit_events
            WHERE organization=%s AND event->>'verdict' IN ('deny','review','error')
            GROUP BY 1,2,3 HAVING count(DISTINCT (team,device)) >= %s
            ORDER BY count(*) DESC,1,2,3""",
            (org, MIN_DEVICES),
        )
        known = {name for names in CLASSES.values() for name in names} | {"unparsed"}
        groups = [
            {"action_class": name, "verdict": verdict, "response": response, "attempts": count}
            for name, verdict, response, count in rows
            if name in known and response in ("block", "continue")
        ]
    return {"minimum_devices_per_group": MIN_DEVICES, "groups": groups}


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
        rows = db.execute(
            """WITH votes AS (
            SELECT team,device,CASE WHEN event->>'reason'='class_rule' THEN event->>'rule_id'
            ELSE event->>'action_class' END AS class,event->'confirmation'->>'outcome' AS answer
            FROM audit_events WHERE organization=%s AND event->>'verdict' IN ('review','deny')
            AND event->>'reason' IN ('no_match','judge_review','judge_escalation','review_rule','class_rule','matched')
            AND event->'confirmation'->>'outcome' IN ('confirmed','declined')
        )
        SELECT class,min(answer),count(*) FROM votes
        GROUP BY class HAVING count(DISTINCT (team,device)) >= %s AND min(answer)=max(answer)
        ORDER BY class""",
            (org, MIN_DEVICES),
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
        "minimum_devices_per_group": MIN_DEVICES,
        "requires_review": True,
        "proposals": candidates,
    }
