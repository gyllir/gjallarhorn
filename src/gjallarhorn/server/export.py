# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Private, read-only snapshots of centrally received event metadata."""

import hashlib
import os
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import psycopg

from ..bundle import encoded
from ..event import Receipt
from ..policy import label
from .retention import RetirementPlan, utc_boundary


def _boundary(value: str) -> datetime:
    """A UTC day, or a full UTC hour such as 2026-01-31T14:00Z."""
    if "T" not in value:
        return utc_boundary(value)
    hour = datetime.strptime(value, "%Y-%m-%dT%H:00Z").replace(tzinfo=UTC)
    if hour.strftime("%Y-%m-%dT%H:00Z") != value:
        raise ValueError("Expected a full UTC hour")
    return hour


def _snapshot(
    dsn: str, org: str, team: str, since: str | None, before: str, write: Callable[[bytes], int]
):
    scope = (label(org), label(team))
    end = _boundary(before)
    clause = "organization=%s AND team=%s AND received_at < %s"
    params: list = [*scope, end]
    plan = None
    if since is None:
        # Retirement works on whole days. Its plan must name the same cutoff.
        utc_boundary(before)
        plan = RetirementPlan(org, team, before)
    else:
        start = _boundary(since)
        if start >= end:
            raise ValueError("Expected a nonempty date range")
        clause += " AND received_at >= %s"
        params.append(start)

    digest = hashlib.sha256()
    count = 0
    with psycopg.connect(dsn) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        db.execute("SET LOCAL TIME ZONE 'UTC'")
        # A receipt gets its time before its transaction commits. Wait well past
        # the API's statement limits so that no later commit lands in this range.
        settled = "SELECT %s <= clock_timestamp()-interval '15 minutes'"
        if "T" in before and db.execute(settled, (end,)).fetchone() != (True,):
            raise ValueError("Wait 15 minutes after the hour ends")
        if not db.execute("SELECT 1 FROM teams WHERE organization=%s AND id=%s", scope).fetchone():
            raise ValueError("Unknown team")
        # Include receipts in the same snapshot. Never export retired IDs or hashes.
        retired = 0
        with db.cursor(name="export_events") as cursor:
            cursor.itersize = 256
            cursor.execute(
                f"""SELECT device,request_id,received_at,superseded_by,event,
                           sha256(convert_to(event::text,'UTF8'))
                    FROM audit_events WHERE {clause} ORDER BY device,request_id""",
                params,
            )
            for device, uid, received, superseded, raw, checksum in cursor:
                if raw is None:
                    if checksum is not None:
                        raise ValueError("Invalid event")
                    retired += 1
                    continue
                receipt = Receipt.model_validate(
                    {
                        "schema": "gjallarhorn.audit.v1",
                        "received_at": received.astimezone(UTC).isoformat(),
                        "event": raw,
                        **({"superseded_by": superseded} if superseded else {}),
                    }
                )
                event = receipt.event
                if (event.organization, event.team, event.device, event.request_id) != (
                    org,
                    team,
                    device,
                    str(uid),
                ):
                    raise ValueError("Receipt mismatch")
                line = encoded(receipt.model_dump(by_alias=True, exclude_unset=True)) + b"\n"
                if write(line) != len(line):
                    raise OSError("Short write")
                digest.update(line)
                count += 1
                if plan is not None:
                    plan.include(device, uid, checksum)
    return {
        "organization": org,
        "team": team,
        "since_utc": since,
        "before_utc": before,
        "events": count,
        "retired": retired,
        "sha256": digest.hexdigest(),
        "retirement_plan": plan.fingerprint() if plan else None,
    }


def export_events(
    dsn: str, org: str, team: str, before: str, output: Path, *, since: str | None = None
) -> dict:
    if os.path.lexists(output):
        raise FileExistsError(output)
    with tempfile.NamedTemporaryFile(
        dir=output.parent, prefix=".gjallarhorn-", delete_on_close=False
    ) as stream:
        result = _snapshot(dsn, org, team, since, before, stream.write)
        stream.flush()
        os.fsync(stream.fileno())
        stream.close()
        # A concurrent creator must win. Never replace a file or follow a destination link.
        os.link(stream.name, output)
    directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return result
