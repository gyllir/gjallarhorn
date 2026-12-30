# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Cohort membership and readiness checks for staged team publications."""

from typing import Literal
from uuid import uuid4

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict

from ..canary import Canary, check_devices
from ..policy import Policy
from .reporting import PEER_TARGET, REPORT_DAY


class Finish(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    decision: Literal["promoted", "aborted"]


def active_devices(db, scope) -> set[str]:
    rows = db.execute(
        """SELECT id FROM principals WHERE organization=%s AND team=%s
        AND kind='device' AND active""",
        scope,
    )
    return {row["id"] for row in rows}


def lock_reports(db, scope, *, shared: bool):
    # Only promotion needs an exclusive view of installation reports. A writer
    # waiting on the organization baseline must not stall device refreshes.
    lock = "pg_advisory_xact_lock_shared" if shared else "pg_advisory_xact_lock"
    db.execute(f"SELECT {lock}(hashtextextended(%s || ':' || %s, 2))", scope)


def lock_promotion(db, org):
    # A promotion changes what devices of other teams have to confirm. Check one at a time.
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 3))", (org,))


def validate(db, scope, state, candidate, spec: Canary):
    if not state["generation"]:
        raise HTTPException(409, "Publish a stable policy first")
    try:
        info = spec.verify(Policy.parse(state["policy"].encode()), candidate)
        check_devices(spec.devices, active_devices(db, scope))
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(422, "Invalid canary or rollback") from None
    if db.execute(
        """SELECT 1 FROM revisions WHERE organization=%s AND team=%s
        AND revision=%s""",
        (*scope, info["rollback_revision"]),
    ).fetchone():
        raise HTTPException(409, "Rollback revision already used")
    return info


def start(db, scope, state, spec, info):
    key = uuid4()
    db.execute(
        """INSERT INTO canary_rollouts
        (organization,team,generation,id,devices,rollback_revision,rollback_policy,
         baseline_generation,review_generation)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            *scope,
            state["generation"] + 1,
            key,
            spec.devices,
            info["rollback_revision"],
            spec.rollback,
            state.get("baseline", {}).get("generation", 0),
            state["review"]["generation"],
        ),
    )
    return key


def status(db, scope, signer):
    row = db.execute(
        """SELECT c.id,c.generation,c.devices,c.rollback_revision,
        v.revision,v.author,v.created_at,r.reviewer,stable.revision AS stable_revision,
        c.baseline_generation=coalesce((SELECT max(generation) FROM baselines
            WHERE organization=c.organization),0) AS baseline_current,
        c.review_generation=coalesce((SELECT max(generation) FROM review_settings
            WHERE organization=c.organization AND team=c.team),0) AS review_current,
        a.active AND coalesce(peer.active,true) AS admins_active
        FROM active_canaries c JOIN revisions v USING(organization,team,generation)
        JOIN revisions stable ON (stable.organization,stable.team,stable.generation)=
                                  (c.organization,c.team,c.generation-1)
        JOIN principals a ON (a.organization,a.team,a.id)=(v.organization,v.team,v.author)
        LEFT JOIN policy_reviews r ON (r.organization,r.team,r.generation)=
                                     (c.organization,c.team,c.generation)
        LEFT JOIN principals peer ON (peer.organization,peer.team,peer.id)=
                                     (r.organization,r.team,r.reviewer)
        WHERE c.organization=%s AND c.team=%s""",
        scope,
    ).fetchone()
    if not row:
        return {"active": False}
    members = db.execute(
        f"""SELECT p.id,p.active,r.generation,{REPORT_DAY},
           coalesce(p.active AND r.generation=c.generation
             AND coalesce(r.baseline_generation,0)=c.baseline_generation
             AND r.peer_generations=peer.generations AND r.expires_at>clock_timestamp() AND r.signer=%s,false) AS confirmed
        FROM active_canaries c JOIN principals p
          ON (p.organization,p.team)=(c.organization,c.team) AND p.id=ANY(c.devices)
        {PEER_TARGET}
        LEFT JOIN device_reports r ON (r.organization,r.team,r.device)=(p.organization,p.team,p.id)
        WHERE c.organization=%s AND c.team=%s ORDER BY p.id""",
        (signer, *scope),
    ).fetchall()
    blocked = [
        name
        for name, flag in (
            ("baseline_changed", "baseline_current"),
            ("review_changed", "review_current"),
            ("admin_revoked", "admins_active"),
        )
        if not row.pop(flag)
    ]
    if any(not item["active"] for item in members):
        blocked.append("device_revoked")
    if len(members) != len(row.pop("devices")) or any(
        item["active"] and not item["confirmed"] for item in members
    ):
        blocked.append("missing_confirmations")
    return {**row, "active": True, "members": members, "blockers": blocked, "ready": not blocked}
