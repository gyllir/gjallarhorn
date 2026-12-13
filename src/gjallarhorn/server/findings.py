"""Append-only analyst decisions. A disposition never changes a hook verdict."""

from typing import Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from ..event import Identifier
from .store import lock_team


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    expected_version: int = Field(ge=0, lt=2**31 - 1)
    owner: Identifier
    priority: Literal["low", "medium", "high", "critical"]
    state: Literal["open", "investigating", "escalated", "accepted", "resolved"]
    note: str = Field(min_length=1, max_length=500)
    hours: int | None = Field(default=None, ge=1, le=720)


def change(db, scope, actor, device, request_id: UUID, update: Change):
    key = (*scope, device, request_id)
    if (
        not update.note.strip()
        or not update.note.isprintable()
        or (update.hours is not None) != (update.state == "accepted")
    ):
        raise HTTPException(422, "Expected rationale and bounded acceptance")
    lock_team(db, scope)
    latest = db.execute(
        """SELECT version,state FROM finding_updates
       WHERE organization=%s AND team=%s AND device=%s AND request_id=%s ORDER BY version DESC LIMIT 1""",
        key,
    ).fetchone()
    version = latest["version"] if latest else 0
    if update.expected_version != version:
        raise HTTPException(409, "Finding changed")
    if (
        not latest
        and not db.execute(
            """SELECT 1 FROM audit_events WHERE organization=%s AND team=%s AND device=%s AND request_id=%s
            AND event->>'verdict' IN ('review','deny','error') AND event->>'source'<>'kiro_replay'""",
            key,
        ).fetchone()
    ):
        raise HTTPException(404, "Receipt unavailable")
    if (not latest or latest["state"] == "resolved") and update.state != "open":
        raise HTTPException(422, "Open the finding first")
    if not db.execute(
        """SELECT 1 FROM principals WHERE organization=%s AND team=%s AND id=%s
        AND kind='admin' AND active""",
        (*scope, update.owner),
    ).fetchone():
        raise HTTPException(422, "Expected an active team administrator")
    return db.execute(
        """INSERT INTO finding_updates
        (organization,team,device,request_id,version,actor,owner,priority,state,note,expires_at)
        VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,clock_timestamp()+%s::integer*interval '1 hour')
        RETURNING version""",
        (
            *key,
            version + 1,
            actor,
            update.owner,
            update.priority,
            update.state,
            update.note.strip(),
            update.hours,
        ),
    ).fetchone()


def queue(db, scope, before=None):
    rows = db.execute(
        """WITH latest AS (
      SELECT DISTINCT ON (device,request_id) device,request_id,version,serial,priority,owner,state,created_at,expires_at
      FROM finding_updates WHERE organization=%s AND team=%s
      ORDER BY device,request_id,version DESC)
      SELECT latest.*,CASE WHEN expires_at<=now() THEN 'expired' ELSE state END AS status,p.active AS assigned
      FROM latest JOIN principals p ON p.organization=%s AND p.team=%s AND p.id=latest.owner
      WHERE (%s::bigint IS NULL OR serial<%s) ORDER BY serial DESC LIMIT 51""",
        (*scope, *scope, before, before),
    ).fetchall()
    return {"rows": rows[:50], "before": rows[49]["serial"] if len(rows) > 50 else None}


def history(db, scope, device, request_id, before=None):
    rows = db.execute(
        """SELECT version,actor,owner,priority,state,note,created_at,expires_at
        FROM finding_updates WHERE organization=%s AND team=%s AND device=%s AND request_id=%s
        AND (%s::bigint IS NULL OR version<%s) ORDER BY version DESC LIMIT 51""",
        (*scope, device, request_id, before, before),
    ).fetchall()
    return {"rows": rows[:50], "before": rows[49]["version"] if len(rows) > 50 else None}
