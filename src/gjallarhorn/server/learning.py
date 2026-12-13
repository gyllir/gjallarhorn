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


def overview(dsn: str, org: str) -> dict:
    """One UTC snapshot. Suppress every small cell independently, including trends."""
    with psycopg.connect(dsn) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        row = db.execute(
            "SELECT transaction_timestamp() FROM organizations WHERE id=%s", (label(org),)
        ).fetchone()
        if not row:
            raise ValueError("Unknown organization")
        rows = db.execute(
            """WITH recent AS (
            SELECT (received_at AT TIME ZONE 'UTC')::date AS day,team,device,
                event->>'action_class' AS class,event->>'verdict' AS verdict,
                event->>'response' AS response,event->'confirmation'->>'outcome' AS answer,
                event->>'reason' AS reason
            FROM audit_events WHERE organization=%s
            AND received_at >= date_trunc('day',transaction_timestamp(),'UTC') - interval '144 hours'
            AND received_at <= transaction_timestamp()
            AND event->>'source'<>'kiro_replay'
            AND event->>'mode'<>'observe'
            AND event->>'verdict' IN ('review','deny','error')
            ), visible AS (
                SELECT class,verdict,response FROM recent
                GROUP BY class,verdict,response
                HAVING count(DISTINCT (team,device)) >= %s
            )
            SELECT day,class,verdict,response,answer,reason='judge_escalation' AS escalated,
                   count(*) AS attempts
            FROM recent JOIN visible USING(class,verdict,response)
            GROUP BY GROUPING SETS ((day,response),(class,verdict,response),(class,answer),(reason='judge_escalation'))
            HAVING count(DISTINCT (team,device)) >= %s
            ORDER BY day DESC NULLS LAST,attempts DESC,class,verdict,response,answer""",
            (org, MIN_DEVICES, MIN_DEVICES),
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
            "minimum": MIN_DEVICES,
        }


def scoped_example(dsn: str, org: str, action_class: str, cwd: str) -> dict:
    """Suggest one literal and its boundaries. No mutation or new policy revision."""
    from ..action_class import LITERALS
    from ..actions import Bash

    label(action_class)
    command = next((key for key, value in LITERALS.items() if value == action_class), None)
    if not command or cwd == "/":
        raise ValueError("Choose a known literal and a specific work directory")
    Bash(command, cwd)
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
