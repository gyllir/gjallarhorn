# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Serialize anchor changes with receipt writes, including concurrent batch retries."""

from pathlib import Path
from typing import Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from ..integrity import RecordNotSetAside, digest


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


def set_aside(
    dsn: str,
    org: str,
    team: str,
    device: str,
    request_id: UUID,
    case: str,
    queue: Path,
    *,
    apply: bool = False,
) -> dict:
    """Move a chain past its next record if the server refuses that record.

    The record itself is not stored. Its ID stays reserved like a retired one, so
    the device steps over it. Its number stays in `superseded_by`, which is empty for
    retired records, and a hold keeps the case, the database login and the time.
    """
    import psycopg
    from psycopg.rows import dict_row

    from ..event import Event
    from ..json_input import decode_json
    from ..policy import label
    from .audit import validate_agent, validate_event

    identity = (label(org), label(team), label(device))
    with queue.open("rb") as stream:
        found = [line for line in stream if str(request_id).encode() in line and len(line) <= 4096]
    records = [r for r in map(decode_json, found) if r.get("request_id") == str(request_id)]
    if len(records) != 1:
        raise RecordNotSetAside("The queue must contain exactly one record with this ID.")
    event = Event.model_validate(records[0])
    if (event.organization, event.team, event.device) != identity:
        raise RecordNotSetAside("The record belongs to another device.")
    if not event.chain:
        raise RecordNotSetAside("The device has no audit chain. Follow docs/recovery.md instead.")
    with psycopg.connect(dsn, row_factory=dict_row) as db:
        lock_device(db, identity)
        if not db.execute(
            """SELECT 1 FROM principals WHERE organization=%s AND team=%s AND id=%s
            AND kind='device' AND active""",
            identity,
        ).fetchone():
            raise RecordNotSetAside("Unknown or revoked device.")
        inserted = db.execute(
            """INSERT INTO audit_events(organization,team,device,request_id,event,superseded_by)
            VALUES (%s,%s,%s,%s,NULL,%s) ON CONFLICT DO NOTHING""",
            (*identity, request_id, event.chain.number),
        )
        if inserted.rowcount != 1:
            raise RecordNotSetAside("The server already has a record with this ID.")
        try:
            advance(db, identity, records[0])
        except HTTPException:
            raise RecordNotSetAside(
                "This is not the next record of the audit chain on the server."
            ) from None
        try:
            validate_agent(db, identity[:2], event)
            validate_event(db, identity[:2], event)
        except HTTPException as exc:
            refusal = exc.detail
        else:
            raise RecordNotSetAside("The server accepts this record. Deliver it as usual.")
        trace = db.execute(
            """INSERT INTO decision_holds(organization,team,device,request_id,case_id)
            VALUES (%s,%s,%s,%s,%s) RETURNING placed_by""",
            (*identity, request_id, label(case)),
        ).fetchone()
        if not trace:
            raise RuntimeError("Missing trace")
        if not apply:
            db.rollback()
    return {
        "organization": org,
        "team": team,
        "device": device,
        "request_id": str(request_id),
        "number": event.chain.number,
        "refusal": refusal,
        "case": case,
        "login": trace["placed_by"],
        "applied": apply,
    }


def gaps(db, scope) -> dict[str, list[int]]:
    """Chain numbers of refused records by device, also for revoked ones."""
    # A separate operations login cannot read the audit table. Only the reports service can.
    readable = db.execute(
        "SELECT has_table_privilege('public.audit_events','SELECT') AS allowed"
    ).fetchone()
    if not readable["allowed"]:
        return {}
    rows = db.execute(
        """SELECT device,array_agg(superseded_by ORDER BY superseded_by) AS numbers
        FROM audit_events WHERE organization=%s AND team=%s
        AND event IS NULL AND superseded_by IS NOT NULL GROUP BY device""",
        scope,
    )
    return {row["device"]: row["numbers"] for row in rows}


def fleet(db, scope, *, exact=False):
    """Heartbeats for the monitoring feed are exact. Everyone else sees the UTC day."""
    from ..policy import Policy

    row = db.execute(
        "SELECT policy FROM baselines WHERE organization=%s ORDER BY generation DESC LIMIT 1",
        (scope[0],),
    ).fetchone()
    settings = Policy.parse(row["policy"].encode(), deny_only=True).installation if row else None
    minutes = (settings or {}).get("stale_minutes", 10)
    rows = db.execute(
        """SELECT p.organization, p.team, p.id,
        CASE WHEN %s THEN h.last_heartbeat ELSE date_trunc('day',h.last_heartbeat,'UTC') END AS last_heartbeat,
        CASE WHEN h.last_heartbeat IS NULL THEN 'missing'
             WHEN h.last_heartbeat < clock_timestamp()-make_interval(mins => %s) THEN 'stale'
             ELSE h.reported_state END AS status
        FROM principals p LEFT JOIN audit_heads h ON (h.organization,h.team,h.device)=(p.organization,p.team,p.id)
        WHERE p.organization=%s AND p.team=%s AND p.active AND p.kind='device' ORDER BY p.id""",
        (exact, minutes, *scope),
    ).fetchall()
    skipped = gaps(db, scope)
    return [
        row | ({"set_aside": skipped[row["id"]]} if row["id"] in skipped else {}) for row in rows
    ]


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
