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
