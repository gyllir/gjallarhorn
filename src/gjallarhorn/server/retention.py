# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Operator-only retirement of team event payloads with replay protection."""

import hashlib
import secrets
from datetime import UTC, date, datetime, time, timedelta

import psycopg

from ..policy import label

FILTER = "organization=%s AND team=%s AND received_at < %s AND event IS NOT NULL"


def utc_boundary(value: str) -> datetime:
    day = date.fromisoformat(value)
    if day.isoformat() != value or day > datetime.now(UTC).date():
        raise ValueError("Expected a past or current UTC day")
    return datetime.combine(day, time.min, tzinfo=UTC)


SCOPE = "(a.organization,a.team,a.device,a.request_id)=(audit_events.organization,audit_events.team,audit_events.device,audit_events.request_id)"
HELD = f"EXISTS (SELECT 1 FROM decision_holds a WHERE {SCOPE} AND a.released_at IS NULL)"
UNRESOLVED = f"COALESCE((SELECT state <> 'resolved' FROM finding_updates a WHERE {SCOPE} ORDER BY version DESC LIMIT 1), false)"
ARCHIVED = f"EXISTS (SELECT 1 FROM decision_archives a WHERE {SCOPE})"


class RetirementPlan:
    """Feed live payloads in database order by device and request ID."""

    def __init__(self, org: str, team: str, before: str):
        self._digest = hashlib.sha256(f"retire-v1/{org}/{team}/{before}\n".encode())

    def include(self, device: str, uid, checksum: bytes) -> None:
        self._digest.update(f"{device}/{uid}/".encode())
        self._digest.update(checksum)

    def archive(self, checksum: bytes):
        self._digest.update(b"archive-v1/" + checksum)

    def fingerprint(self) -> str:
        return self._digest.hexdigest()


def retire(
    dsn: str,
    org: str,
    team: str,
    before: str | None,
    apply: str | None = None,
    *,
    include_archives: bool = False,
) -> dict:
    scope = (label(org), label(team))
    if before is not None:
        utc_boundary(before)
    count = archives = 0
    eligible = f"{FILTER} AND NOT {HELD} AND NOT {UNRESOLVED}"
    if not include_archives:
        eligible += f" AND NOT {ARCHIVED}"
    with psycopg.connect(dsn) as db:
        if apply is None:
            db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        else:
            from .store import lock_team

            db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            lock_team(db, scope)
        if not db.execute("SELECT 1 FROM teams WHERE organization=%s AND id=%s", scope).fetchone():
            raise ValueError("Unknown team")
        if before is None:
            row = db.execute(
                "SELECT retention_days FROM organizations WHERE id=%s", (org,)
            ).fetchone()
            if not row:
                raise ValueError("Unknown organization")
            before = (datetime.now(UTC).date() - timedelta(days=row[0])).isoformat()
        params = (*scope, utc_boundary(before))
        plan = RetirementPlan(org, team, before)
        excluded = db.execute(
            f"""SELECT count(*) FILTER(WHERE {HELD}),count(*) FILTER(WHERE NOT {HELD} AND {ARCHIVED}),count(*) FILTER(WHERE {UNRESOLVED})
            FROM audit_events WHERE {FILTER}""",
            params,
        ).fetchone()
        if excluded is None:
            raise RuntimeError("Missing summary")
        held, stored, unresolved = excluded
        # A server-side cursor bounds operator memory even on a large backlog.
        with db.cursor(name="retirement") as cursor:
            cursor.execute(
                f"""SELECT device,request_id,sha256(convert_to(event::text,'UTF8')),
                        (SELECT fingerprint FROM decision_archives a WHERE {SCOPE})
                         FROM audit_events WHERE {eligible} ORDER BY device,request_id""",
                params,
            )
            for device, uid, checksum, archive in cursor:
                plan.include(device, uid, checksum)
                if archive is not None:
                    plan.archive(archive)
                    archives += 1
                count += 1
        fingerprint = plan.fingerprint()
        if apply is not None:
            if not secrets.compare_digest(fingerprint, apply):
                raise ValueError("Plan mismatch")
            if archives:
                deleted = db.execute(
                    f"""DELETE FROM decision_archives a WHERE EXISTS
                    (SELECT 1 FROM audit_events WHERE {SCOPE} AND {FILTER} AND NOT {HELD} AND NOT {UNRESOLVED})""",
                    params,
                )
                if deleted.rowcount != archives:
                    raise RuntimeError("Archive retirement changed")
            result = db.execute(
                f"""UPDATE audit_events
                         SET event=NULL,superseded_by=NULL
                         WHERE {eligible}""",
                params,
            )
            if result.rowcount != count:
                raise RuntimeError("Retirement changed during execution")
    return {
        "organization": org,
        "team": team,
        "before_utc": before,
        "events": count,
        **({"unresolved": unresolved} if unresolved else {}),
        **({"held": held} if held else {}),
        **({"protected_archives": stored} if stored and not include_archives else {}),
        **({"archives": archives} if archives else {}),
        "plan": fingerprint,
        "applied": apply is not None,
    }
