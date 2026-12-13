"""One serialized publication path for direct and independently reviewed changes."""

from typing import Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from ..planning import state_digest
from ..policy import Policy
from .store import lock_baseline, lock_team


class Publish(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    expected_generation: int = Field(ge=0)
    expected_state: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    policy: str = Field(max_length=1024 * 1024)


class Resolution(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    decision: Literal["approved", "rejected", "withdrawn"]
    expected_state: str = Field(pattern=r"^[a-f0-9]{64}$")


def current(db, scope):
    layers = db.execute(
        """SELECT
            (SELECT row_to_json(t) FROM (
                SELECT revision, generation, policy FROM revisions
                WHERE organization=%s AND team=%s ORDER BY generation DESC LIMIT 1
            ) t) AS team,
            (SELECT row_to_json(b) FROM (
                SELECT revision, generation, policy FROM baselines
                WHERE organization=%s ORDER BY generation DESC LIMIT 1
            ) b) AS baseline""",
        (*scope, scope[0]),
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
    return {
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
                        AND id=%s AND active AND kind='admin'""",
        (*scope, actor),
    ).fetchone():
        raise HTTPException(403, "Forbidden")
    return policy_state(db, scope)


def _parse(text):
    try:
        raw = text.encode()
        if len(raw) > 1024 * 1024 or "\x00" in text:
            raise ValueError
        return Policy.parse(raw)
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
    if state["review"]["required"] != propose:
        raise HTTPException(409, "Publication method does not match review setting")
    if propose and not body.expected_state:
        raise HTTPException(422, "Missing policy context")
    if body.expected_state and body.expected_state != state_digest(state):
        raise HTTPException(409, "Policy context changed")
    if body.expected_generation != state["generation"]:
        raise HTTPException(409, "Stale generation")
    if not propose:
        return _insert(db, scope, state["generation"] + 1, policy.revision, body.policy, author)
    if db.execute(
        "SELECT 1 FROM revisions WHERE organization=%s AND team=%s AND revision=%s",
        (*scope, policy.revision),
    ).fetchone():
        raise HTTPException(409, "Revision already used")
    key = uuid4()
    db.execute(
        """INSERT INTO policy_proposals
        (organization,team,id,author,revision,policy,base_digest) VALUES (%s,%s,%s,%s,%s,%s,%s)""",
        (*scope, key, author, policy.revision, body.policy, body.expected_state),
    )
    return {"revision": policy.revision, "id": key, "status": "pending"}


def proposals(db, scope, *, key: UUID | None = None, state=None):
    if state is None:
        state = policy_state(db, scope)
    digest = state_digest(state)
    fields = ",p.policy" if key else ""
    clause = "AND p.id=%s" if key else ""
    rows = db.execute(
        f"""SELECT p.id,p.author,p.revision,p.created_at,p.base_digest,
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
    generation = None
    if body.decision == "approved":
        if row["status"] != "pending" or not state["review"]["required"]:
            raise HTTPException(409, "Proposal stale")
        # Only the stored candidate can be published. Revalidate under current engine rules.
        policy = _parse(row["policy"])
        generation = state["generation"] + 1
        _insert(db, scope, generation, policy.revision, row["policy"], row["author"])
    db.execute(
        """INSERT INTO policy_reviews (organization,team,id,reviewer,decision,generation)
                  VALUES (%s,%s,%s,%s,%s,%s)""",
        (*scope, key, reviewer, body.decision, generation),
    )
    return {
        "id": key,
        "status": body.decision,
        "generation": generation,
        "revision": row["revision"],
    }
