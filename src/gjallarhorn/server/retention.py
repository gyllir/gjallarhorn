"""Operator-only retirement of team event payloads with replay protection."""

import hashlib
import secrets
from datetime import UTC, date, datetime, time

import psycopg

from ..policy import label

FILTER = "organization=%s AND team=%s AND received_at < %s AND event IS NOT NULL"


def retire(dsn: str, org: str, team: str, before: str, apply: str | None = None) -> dict:
    day = date.fromisoformat(before)
    if day.isoformat() != before or day > datetime.now(UTC).date():
        raise ValueError("Expected a past or current UTC day")
    scope = (label(org), label(team))
    params = (*scope, datetime.combine(day, time.min, tzinfo=UTC))
    plan = hashlib.sha256(f"retire-v1/{org}/{team}/{before}\n".encode())
    count = 0
    with psycopg.connect(dsn) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        if not db.execute("SELECT 1 FROM teams WHERE organization=%s AND id=%s", scope).fetchone():
            raise ValueError("Unknown team")
        # A server-side cursor bounds operator memory even on a large backlog.
        with db.cursor(name="retirement") as cursor:
            cursor.execute(
                f"""SELECT device,request_id,sha256(convert_to(event::text,'UTF8'))
                         FROM audit_events WHERE {FILTER} ORDER BY device,request_id""",
                params,
            )
            for device, uid, checksum in cursor:
                plan.update(f"{device}/{uid}/".encode())
                plan.update(checksum)
                count += 1
        fingerprint = plan.hexdigest()
        if apply is not None:
            if not secrets.compare_digest(fingerprint, apply):
                raise ValueError("Plan mismatch")
            result = db.execute(
                f"""UPDATE audit_events
                         SET receipt_hash=sha256(convert_to(event::text,'UTF8')),event=NULL
                         WHERE {FILTER}""",
                params,
            )
            if result.rowcount != count:
                raise RuntimeError("Retirement changed during execution")
    return {
        "organization": org,
        "team": team,
        "before_utc": before,
        "events": count,
        "plan": fingerprint,
        "applied": apply is not None,
    }
