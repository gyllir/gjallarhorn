# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""One serialized publication path for direct and independently reviewed changes."""

from typing import Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import HTTPException
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from ..canary import Canary, check_devices
from ..planning import state_digest
from ..policy import Policy
from . import canary
from .store import lock_baseline, lock_team


class Publish(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    expected_generation: int = Field(ge=0)
    expected_state: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    policy: str = Field(max_length=1024 * 1024)
    canary: Canary | None = None


class Resolution(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    decision: Literal["approved", "rejected", "withdrawn"]
    canary_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    expected_state: str = Field(pattern=r"^[a-f0-9]{64}$")


def current(db, scope, device: str | None = None):
    layers = db.execute(
        """SELECT
            (SELECT row_to_json(t) FROM (
                SELECT v.revision, v.generation, v.policy FROM revisions v
                LEFT JOIN active_canaries c USING (organization,team,generation)
                WHERE v.organization=%s AND v.team=%s
                  AND (c.id IS NULL OR %s::text IS NULL OR %s=ANY(c.devices))
                ORDER BY v.generation DESC LIMIT 1
            ) t) AS team,
            (SELECT row_to_json(b) FROM (
                SELECT revision, generation, policy FROM baselines
                WHERE organization=%s ORDER BY generation DESC LIMIT 1
            ) b) AS baseline""",
        (*scope, device, device, scope[0]),
    ).fetchone()
    result = layers["team"] or {"generation": 0}
    if layers["baseline"]:
        result["baseline"] = layers["baseline"]
    return result


def policy_state(db, scope):
    setting = db.execute(
        """SELECT generation,required FROM review_settings
           WHERE organization=%s AND team=%s ORDER BY generation DESC LIMIT 1""",
        scope,
    ).fetchone()
    trial = db.execute(
        "SELECT id FROM active_canaries WHERE organization=%s AND team=%s", scope
    ).fetchone()
    return {
        **({"rollout_id": str(trial["id"])} if trial else {}),
        "organization": scope[0],
        "team": scope[1],
        "review": setting or {"generation": 0, "required": False},
        **current(db, scope),
    }


def _locked(db, scope, actor):
    lock_team(db, scope)
    lock_baseline(db, scope[0], shared=True)
    # A revocation may have committed while this writer waited for the lock.
    if not db.execute(
        """SELECT 1 FROM principals WHERE organization=%s AND team=%s
                        AND id=%s AND active AND kind IN ('admin','policy')""",
        (*scope, actor),
    ).fetchone():
        raise HTTPException(403, "Forbidden")
    return policy_state(db, scope)


def _parse(text):
    try:
        raw = text.encode()
        if len(raw) > 1024 * 1024 or "\x00" in text:
            raise ValueError
        return Policy.parse(raw, new=True)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(422, "Invalid policy") from None


def _insert(db, scope, generation, revision, text, author):
    try:
        db.execute(
            """INSERT INTO revisions (organization,team,generation,revision,policy,author)
               VALUES (%s,%s,%s,%s,%s,%s)""",
            (*scope, generation, revision, text, author),
        )
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "Revision already used") from None
    return {"revision": revision, "generation": generation}


def submit(db, scope, author, body: Publish, *, propose: bool):
    policy = _parse(body.policy)
    state = _locked(db, scope, author)
    if state.get("rollout_id"):
        raise HTTPException(409, "Finish the current canary first")
    if state["review"]["required"] != propose:
        raise HTTPException(409, "Publication method does not match review setting")
    if (propose or body.canary) and not body.expected_state:
        raise HTTPException(422, "Missing policy context")
    if body.expected_state and body.expected_state != state_digest(state):
        raise HTTPException(409, "Policy context changed")
    if body.expected_generation != state["generation"]:
        raise HTTPException(409, "Stale generation")
    info = canary.validate(db, scope, state, policy.revision, body.canary) if body.canary else None
    if not propose:
        result = _insert(db, scope, state["generation"] + 1, policy.revision, body.policy, author)
        if body.canary:
            result["rollout_id"] = canary.start(db, scope, state, body.canary, info)
        return result
    if db.execute(
        "SELECT 1 FROM revisions WHERE organization=%s AND team=%s AND revision=%s",
        (*scope, policy.revision),
    ).fetchone():
        raise HTTPException(409, "Revision already used")
    key = uuid4()
    db.execute(
        """INSERT INTO policy_proposals
        (organization,team,id,author,revision,policy,base_digest,canary) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            *scope,
            key,
            author,
            policy.revision,
            body.policy,
            body.expected_state,
            Jsonb(body.canary.model_dump()) if body.canary else None,
        ),
    )
    return {"revision": policy.revision, "id": key, "status": "pending"}


def proposals(db, scope, *, key: UUID | None = None, state=None, staged=True):
    if state is None:
        state = policy_state(db, scope)
    digest = state_digest(state)
    fields = ",p.policy,p.canary" if key else ""
    clause = "AND p.id=%s" if key else "" if staged else "AND p.canary IS NULL"
    rows = db.execute(
        f"""SELECT p.id,p.author,p.revision,p.created_at,p.base_digest,p.canary->'devices' AS cohort,
          r.reviewer,r.created_at AS resolved_at,r.generation,
          coalesce(r.decision,CASE WHEN p.base_digest<>%s OR NOT a.active THEN 'stale'
                                    ELSE 'pending' END) AS status {fields}
          FROM policy_proposals p
          JOIN principals a ON (a.organization,a.team,a.id)=(p.organization,p.team,p.author)
          LEFT JOIN policy_reviews r ON (r.organization,r.team,r.id)=(p.organization,p.team,p.id)
          WHERE p.organization=%s AND p.team=%s {clause}
          ORDER BY p.created_at DESC,p.id LIMIT 100""",
        (digest, *scope, key) if key else (digest, *scope),
    ).fetchall()
    active = None
    for row in rows:
        cohort = row.pop("cohort")
        row["staged"] = cohort is not None
        if cohort is not None and row["status"] == "pending":
            if active is None:
                active = canary.active_devices(db, scope)
            try:
                check_devices(cohort, active)
            except ValueError:
                row["status"] = "stale"
    if key:
        if not rows:
            raise HTTPException(404, "Unknown proposal")
        return rows[0]
    return rows


def resolve(db, scope, key: UUID, reviewer, body: Resolution):
    state = _locked(db, scope, reviewer)
    row = proposals(db, scope, key=key, state=state)
    if row["reviewer"] or body.expected_state != row["base_digest"]:
        raise HTTPException(409, "Proposal changed")
    if (row["author"] == reviewer) != (body.decision == "withdrawn"):
        raise HTTPException(403, "Independent review required")
    if (
        body.decision != "withdrawn"
        and db.execute(
            """SELECT 1 FROM principals a JOIN principals b USING (organization,team,external_subject)
            WHERE organization=%s AND team=%s AND a.id=%s AND b.id=%s""",
            (*scope, row["author"], reviewer),
        ).fetchone()
    ):
        # The same person under a replaced grant.
        raise HTTPException(403, "Independent review required")
    generation = None
    rollout = None
    if body.decision == "approved":
        if row["status"] != "pending" or not state["review"]["required"]:
            raise HTTPException(409, "Proposal stale")
        # Only the stored candidate can be published. Revalidate under current engine rules.
        policy = _parse(row["policy"])
        spec = Canary.model_validate(row["canary"]) if row["canary"] else None
        info = canary.validate(db, scope, state, policy.revision, spec) if spec else None
        if body.canary_digest != (info["digest"] if info else None) or state.get("rollout_id"):
            raise HTTPException(409, "Confirm the exact canary plan")
        generation = state["generation"] + 1
        _insert(db, scope, generation, policy.revision, row["policy"], row["author"])
        if spec:
            rollout = canary.start(db, scope, state, spec, info)
    db.execute(
        """INSERT INTO policy_reviews (organization,team,id,reviewer,decision,generation)
                  VALUES (%s,%s,%s,%s,%s,%s)""",
        (*scope, key, reviewer, body.decision, generation),
    )
    return {
        "id": key,
        "status": body.decision,
        **({"rollout_id": rollout} if rollout else {}),
        "generation": generation,
        "revision": row["revision"],
    }


def finish(db, scope, key: UUID, actor, decision, signer):
    state = _locked(db, scope, actor)
    if state.get("rollout_id") != str(key):
        raise HTTPException(409, "No matching active rollout")
    if decision == "promoted":
        canary.lock_promotion(db, scope[0])
        canary.lock_reports(db, scope, shared=False)
    trial = canary.status(db, scope, signer)
    if trial["generation"] != state["generation"]:
        raise HTTPException(409, "Rollout superseded")
    if decision == "promoted":
        if trial["reviewer"] and actor == trial["author"]:
            raise HTTPException(403, "Independent promotion required")
        if not trial["ready"]:
            raise HTTPException(409, "Rollout blocked")
        result = {"generation": state["generation"], "revision": state["revision"]}
    else:
        fallback = db.execute(
            """SELECT rollback_policy FROM active_canaries
            WHERE organization=%s AND team=%s AND id=%s""",
            (*scope, key),
        ).fetchone()
        result = _insert(
            db,
            scope,
            state["generation"] + 1,
            trial["rollback_revision"],
            fallback["rollback_policy"],
            actor,
        )
    db.execute(
        """INSERT INTO canary_decisions (organization,team,generation,decision,actor)
                   VALUES (%s,%s,%s,%s,%s)""",
        (*scope, state["generation"], decision, actor),
    )
    return {**result, "rollout_id": key, "decision": decision}
