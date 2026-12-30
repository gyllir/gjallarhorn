# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Serialize anchor changes with receipt writes, including concurrent batch retries."""

from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from ..integrity import digest


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    number: int = Field(ge=0, lt=2**63)
    digest: str = Field(pattern="^[0-9a-f]{64}$")
    state: Literal["intact", "unchecked", "changed", "broken"]


def _lock(db, identity):
    db.execute(
        """INSERT INTO audit_heads(organization,team,device)
        VALUES (%s,%s,%s) ON CONFLICT DO NOTHING""",
        identity,
    )
    return db.execute(
        """SELECT * FROM audit_heads WHERE organization=%s AND team=%s AND device=%s
        FOR UPDATE""",
        identity,
    ).fetchone()


def advance(db, identity, payload):
    link = payload.get("chain")
    if not link:
        if db.execute(
            "SELECT 1 FROM audit_heads WHERE organization=%s AND team=%s AND device=%s", identity
        ).fetchone():
            raise HTTPException(409, "Sequence required")
        return
    row = _lock(db, identity)
    if (link["number"], link["previous"]) != (row["position"] + 1, row["digest"]):
        raise HTTPException(409, "Sequence conflict")
    value = digest(payload)
    if link["number"] == row["reported_position"] and value != row["reported_digest"]:
        raise HTTPException(409, "Heartbeat conflict")
    db.execute(
        """UPDATE audit_heads SET position=%s,digest=%s
        WHERE organization=%s AND team=%s AND device=%s""",
        (link["number"], value, *identity),
    )


def record(db, identity, report: Heartbeat):
    row = _lock(db, identity)
    status: str = report.state
    high = max(row["position"], row["reported_position"] or 0)
    if status != "broken":
        if report.number < high:
            status = "rollback"
        elif (report.number == row["position"] and report.digest != row["digest"]) or (
            report.number == row["reported_position"] and report.digest != row["reported_digest"]
        ):
            status = "mismatch"
        elif report.number > row["position"] and status != "changed":
            status = "pending"
    db.execute(
        """UPDATE audit_heads SET last_heartbeat=clock_timestamp(),reported_state=%s
        WHERE organization=%s AND team=%s AND device=%s""",
        (status, *identity),
    )
    # Retain the earliest outstanding commitment until the matching event arrives.
    if (
        status not in ("rollback", "mismatch", "broken")
        and (row["reported_position"] or 0) <= row["position"]
    ):
        db.execute(
            """UPDATE audit_heads SET reported_position=%s,reported_digest=%s
            WHERE organization=%s AND team=%s AND device=%s""",
            (report.number, report.digest, *identity),
        )
    return {"status": status}


def fleet(db, scope, *, exact=False):
    """Heartbeats for the monitoring feed are exact. Everyone else sees the UTC day."""
    from ..policy import Policy

    row = db.execute(
        "SELECT policy FROM baselines WHERE organization=%s ORDER BY generation DESC LIMIT 1",
        (scope[0],),
    ).fetchone()
    settings = Policy.parse(row["policy"].encode(), deny_only=True).installation if row else None
    minutes = (settings or {}).get("stale_minutes", 10)
    return db.execute(
        """SELECT p.organization, p.team, p.id,
        CASE WHEN %s THEN h.last_heartbeat ELSE date_trunc('day',h.last_heartbeat,'UTC') END AS last_heartbeat,
        CASE WHEN h.last_heartbeat IS NULL THEN 'missing'
             WHEN h.last_heartbeat < clock_timestamp()-make_interval(mins => %s) THEN 'stale'
             ELSE h.reported_state END AS status
        FROM principals p LEFT JOIN audit_heads h ON (h.organization,h.team,h.device)=(p.organization,p.team,p.id)
        WHERE p.organization=%s AND p.team=%s AND p.active AND p.kind='device' ORDER BY p.id""",
        (exact, minutes, *scope),
    ).fetchall()


def lock_device(db, identity):
    """Order overlapping receipts of one device before the first of them takes a row lock."""
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,3307182))", ("/".join(identity),))


def reserve_event(db, identity, limit: int):
    # Count committed new receipts across replicas. Retries and rolled back batches are free.
    # A statement that waited can carry the previous minute. It counts in the current one.
    row = db.execute(
        """INSERT INTO audit_rates AS r(organization,team,device,minute,accepted)
        VALUES (%s,%s,%s,date_trunc('minute',statement_timestamp()),1)
        ON CONFLICT (organization,team,device) DO UPDATE SET
          minute=CASE WHEN r.minute-excluded.minute BETWEEN interval '0' AND interval '1 minute'
            THEN r.minute ELSE excluded.minute END,
          accepted=CASE WHEN r.minute-excluded.minute BETWEEN interval '0' AND interval '1 minute'
            THEN r.accepted+1 ELSE 1 END
        WHERE r.minute-excluded.minute NOT BETWEEN interval '0' AND interval '1 minute'
          OR r.accepted<%s RETURNING accepted""",
        (*identity, limit),
    ).fetchone()
    if not row:
        raise HTTPException(429, "Device receipt limit reached", headers={"Retry-After": "60"})
