# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Write-once encrypted decision storage. No HTTP read path."""

import base64
import hashlib

import psycopg
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from ..control import _write
from ..policy import label

MATCH = "organization=%s AND team=%s AND device=%s AND request_id=%s"


class Deposit(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    challenge: str = Field(pattern="^[a-f0-9]{64}$")
    sealed: str = Field(max_length=2800000)


def accept(db, principal, request_id, body):
    try:
        sealed = base64.b64decode(body.sealed, validate=True)
    except ValueError:
        raise HTTPException(422, "Invalid envelope") from None
    if not 16480 <= len(sealed) <= 2097248 or (len(sealed) - 96) % 16384:
        raise HTTPException(422, "Invalid envelope length")
    scope = (principal["organization"], principal["team"], principal["id"], request_id)
    # Wait before the live receipt lookup. Under READ COMMITTED that next
    # statement sees any retirement that completed while this request waited.
    from .store import lock_team

    lock_team(db, scope[:2])
    proof = db.execute(
        "SELECT public.challenge_matches(%s,%s,%s,%s,%s) AS matches",
        (*scope, body.challenge),
    ).fetchone()
    if not proof or not proof["matches"]:
        raise HTTPException(409, "No matching receipt")
    quota = db.execute(
        """SELECT team_archive_limit FROM organizations WHERE id=%s""", (scope[0],)
    ).fetchone()
    if not quota:
        raise HTTPException(503, "Unknown archive limit")
    if not db.execute(f"SELECT 1 FROM decision_archives WHERE {MATCH}", scope).fetchone():
        used = db.execute(
            """SELECT count(*) AS total FROM decision_archives
                            WHERE organization=%s AND team=%s""",
            scope[:2],
        ).fetchone()
        if not used or used["total"] >= quota["team_archive_limit"]:
            raise HTTPException(409, "Team archive limit reached")
    db.execute(
        """INSERT INTO decision_archives(organization,team,device,request_id,challenge,sealed)
        VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
        (*scope, body.challenge, sealed),
    )
    row = db.execute(f"SELECT fingerprint FROM decision_archives WHERE {MATCH}", scope).fetchone()
    fingerprint = hashlib.sha256(sealed).digest()
    if not row or row["fingerprint"] != fingerprint:
        raise HTTPException(409, "Different archive")
    return {"sha256": fingerprint.hex()}


def manage(dsn, args):
    scope = (label(args.org), label(args.team), label(args.device), args.request_id)
    case = label(args.case)
    with psycopg.connect(dsn) as db:
        if args.cmd == "archive-hold":
            db.execute("SELECT pg_advisory_xact_lock_shared(hashtext(%s),hashtext(%s))", scope[:2])
            if args.release:
                changed = db.execute(
                    f"""UPDATE decision_holds SET released_at=clock_timestamp(),released_by=session_user
                    WHERE {MATCH} AND case_id=%s AND released_at IS NULL""",
                    (*scope, case),
                )
            else:
                changed = db.execute(
                    f"""INSERT INTO decision_holds(organization,team,device,request_id,case_id)
                    SELECT organization,team,device,request_id,%s FROM audit_events WHERE {MATCH}
                    AND event IS NOT NULL""",
                    (case, *scope),
                )
            if changed.rowcount != 1:
                raise ValueError("No matching live record")
            return
        row = db.execute(
            f"SELECT sealed,challenge FROM decision_archives WHERE {MATCH}", scope
        ).fetchone()
        if not row:
            raise ValueError("Archive unavailable")
        db.execute(
            """INSERT INTO decision_exports(organization,team,device,request_id,case_id,purpose)
         VALUES(%s,%s,%s,%s,%s,%s)""",
            (*scope, case, label(args.purpose)),
        )
    # Export access is committed even if the private output cannot be created.
    _write(args.output, base64.b64encode(row[0]).decode("ascii"))
    print(row[1])
