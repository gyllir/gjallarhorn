# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Detached approvals for one exact organization policy impact plan."""

import re
import time

import psycopg
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from ..bundle import encoded
from ..policy import label
from ..verification import verification_key

CONTEXT = b"gjallarhorn:baseline-approval:v1\0"
LIFETIME = 86400


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    name: str
    plan: str = Field(pattern=r"^[a-f0-9]{64}$")
    issued: int = Field(ge=0)
    signature: str = Field(pattern=r"^[a-f0-9]{128}$")


def settings(db, org: str) -> dict:
    row = db.execute(
        """SELECT generation,reviewers FROM baseline_settings
           WHERE organization=%s ORDER BY generation DESC LIMIT 1""",
        (org,),
    ).fetchone()
    return (
        {"generation": row[0], "reviewers": row[1]} if row else {"generation": 0, "reviewers": {}}
    )


def configure(dsn: str, org: str, expected: int, reviewers: list[str]) -> dict:
    from .store import lock_baseline

    label(org)
    people: dict[str, str] = {}
    if reviewers and not 2 <= len(reviewers) <= 32:
        raise ValueError("Expected two to 32 distinct reviewers")
    for item in reviewers:
        name, _, key = item.partition("=")
        if not re.fullmatch(r"[a-f0-9]{64}", key) or name in people or key in people.values():
            raise ValueError("Expected distinct names and public keys")
        verification_key(bytes.fromhex(key))
        people[label(name)] = key
    with psycopg.connect(dsn) as db:
        lock_baseline(db, org, shared=False)
        if settings(db, org)["generation"] != expected:
            raise ValueError("Stale reviewer configuration")
        db.execute(
            "INSERT INTO baseline_settings (organization,generation,reviewers) VALUES (%s,%s,%s)",
            (org, expected + 1, Jsonb(people)),
        )
        return settings(db, org)


def sign(preview: dict, plan: str, key: Ed25519PrivateKey) -> dict:
    public = key.public_key().public_bytes_raw().hex()
    people = preview["review"]["reviewers"]
    name = next((name for name, value in people.items() if value == public), None)
    if not name or preview["plan"] != plan:
        raise ValueError("Unknown reviewer or changed plan")
    statement = {"name": name, "plan": plan, "issued": int(time.time())}
    return {**statement, "signature": key.sign(CONTEXT + encoded(statement)).hex()}


def verify(review: dict, plan: str | None, documents: list[dict]) -> None:
    people = review["reviewers"]
    if not people and not documents:
        return
    if not people or not plan or len(documents) != 2:
        raise ValueError("Expected a reviewed plan and two approvals")
    now = int(time.time())
    seen = set()
    for document in documents:
        approval = Approval.model_validate(document)
        public = people.get(approval.name)
        if not public or public in seen or approval.plan != plan:
            raise ValueError("Invalid reviewer or plan")
        if not -30 <= now - approval.issued < LIFETIME:
            raise ValueError("Stale approval")
        key = verification_key(bytes.fromhex(public))
        statement = approval.model_dump(exclude={"signature"})
        try:
            key.verify(bytes.fromhex(approval.signature), CONTEXT + encoded(statement))
        except InvalidSignature:
            raise ValueError("Invalid approval") from None
        seen.add(public)
