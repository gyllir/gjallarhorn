"""Operator-only retirement of team event payloads with replay protection."""

import hashlib
import secrets
from datetime import UTC, date, datetime, time

import psycopg

from ..policy import label

FILTER = "organization=%s AND team=%s AND received_at < %s AND event IS NOT NULL"


def utc_boundary(value: str) -> datetime:
    day = date.fromisoformat(value)
    if day.isoformat() != value or day > datetime.now(UTC).date():
        raise ValueError("Expected a past or current UTC day")
    return datetime.combine(day, time.min, tzinfo=UTC)


class RetirementPlan:
    """Feed live payloads in database order by device and request ID."""

    def __init__(self, org: str, team: str, before: str):
        self._digest = hashlib.sha256(f"retire-v1/{org}/{team}/{before}\n".encode())

    def include(self, device: str, uid, checksum: bytes) -> None:
        self._digest.update(f"{device}/{uid}/".encode())
        self._digest.update(checksum)

    def fingerprint(self) -> str:
        return self._digest.hexdigest()


def retire(dsn: str, org: str, team: str, before: str, apply: str | None = None) -> dict:
    scope = (label(org), label(team))
    params = (*scope, utc_boundary(before))
    plan = RetirementPlan(org, team, before)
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
                plan.include(device, uid, checksum)
                count += 1
        fingerprint = plan.fingerprint()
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
