# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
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


def change(db, scope, actor, device, request_id: UUID, update: Change, *, specialists_only=False):
    key = (*scope, device, request_id)
    if (
        not update.note.strip()
        or not update.note.isprintable()
        or (update.hours is not None) != (update.state == "accepted")
    ):
        raise HTTPException(422, "Expected rationale and bounded acceptance")
    lock_team(db, scope)
    if not db.execute(
        """SELECT 1 FROM principals WHERE organization=%s AND team=%s AND id=%s
        AND kind IN ('admin','responder') AND active""",
        (*scope, actor),
    ).fetchone():
        raise HTTPException(403, "Forbidden")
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
        AND kind IN ('admin','responder') AND active AND (NOT %s OR kind='responder')""",
        (*scope, update.owner, specialists_only),
    ).fetchone():
        raise HTTPException(422, "Expected an active findings owner")
    return db.execute(
        """INSERT INTO finding_updates
        (organization,team,device,request_id,version,actor,owner,priority,state,note,expires_at,serial)
        OVERRIDING SYSTEM VALUE VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,clock_timestamp()+%s::integer*interval '1 hour',
          (SELECT coalesce(max(serial),0)+1 FROM finding_updates WHERE organization=%s AND team=%s))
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
            *scope,
        ),
    ).fetchone()


type QueueView = Literal["all", "unresolved", "attention"]


def queue(db, scope, before=None, view: QueueView = "all", *, specialists_only=False, split=False):
    # The same conflicts end the owner's access. A split service sees other teams only here.
    conflicts = (
        "public.gj_duty_conflicts c WHERE (c.organization,c.team,c.id)=(p.organization,p.team,p.id)"
        if split
        else """principals c WHERE c.active AND c.organization=p.organization
            AND c.external_subject=p.external_subject AND c.kind<>p.kind"""
    )
    # Resolve the latest version before applying the cursor or the view.
    result = db.execute(
        f"""WITH latest AS (
      SELECT DISTINCT ON (device,request_id) device,request_id,version,serial,priority,owner,state,created_at,expires_at
      FROM finding_updates WHERE organization=%s AND team=%s
      ORDER BY device,request_id,version DESC),
      visible AS (
      SELECT latest.*,CASE WHEN expires_at<=now() THEN 'expired' ELSE state END AS status,assigned,
        state<>'resolved' AND (NOT assigned OR coalesce(expires_at<=now(),false)
          OR state='escalated' OR (priority='critical' AND state<>'accepted')) AS attention
      FROM latest JOIN principals p ON p.organization=%s AND p.team=%s AND p.id=latest.owner
      CROSS JOIN LATERAL (SELECT p.active AND (NOT %s OR (p.kind='responder'
        AND NOT EXISTS (SELECT 1 FROM {conflicts}))) AS assigned) access),
      page AS (
      SELECT * FROM visible
      WHERE (%s::bigint IS NULL OR serial<%s) AND
       CASE %s::text WHEN 'all' THEN true WHEN 'unresolved' THEN state<>'resolved' WHEN 'attention' THEN attention ELSE false END
      ORDER BY serial DESC LIMIT 51)
      SELECT count(*) AS total,count(*) FILTER(WHERE state<>'resolved') AS unresolved,
        count(*) FILTER(WHERE attention) AS attention,
        count(*) FILTER(WHERE status='expired') AS expired,
        count(*) FILTER(WHERE NOT assigned AND state<>'resolved') AS unassigned,
        (SELECT jsonb_agg(page ORDER BY serial DESC) FROM page) AS rows FROM visible""",
        (*scope, *scope, specialists_only, before, before, view),
    ).fetchone()
    rows = result.pop("rows") or []
    return {
        "summary": result,
        "rows": rows[:50],
        "before": rows[49]["serial"] if len(rows) > 50 else None,
    }


def history(db, scope, device, request_id, before=None):
    rows = db.execute(
        """SELECT version,actor,owner,priority,state,note,created_at,expires_at
        FROM finding_updates WHERE organization=%s AND team=%s AND device=%s AND request_id=%s
        AND (%s::bigint IS NULL OR version<%s) ORDER BY version DESC LIMIT 51""",
        (*scope, device, request_id, before, before),
    ).fetchall()
    return {"rows": rows[:50], "before": rows[49]["version"] if len(rows) > 50 else None}
