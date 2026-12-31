# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Apply a versioned, complete directory snapshot for one person on the operator host."""

import hashlib
import secrets
from typing import Literal

import psycopg
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from ..bundle import encoded
from ..event import Identifier
from .store import _binding_lock, _reference, digest, lock_team


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Entry(Strict):
    organization: Identifier
    subject: str = Field(min_length=1, max_length=512)
    generation: int = Field(ge=1, lt=2**63)
    groups: list[Identifier] = Field(max_length=256)
    devices: list[Identifier] = Field(max_length=32)


class Mapping(Strict):
    team: Identifier
    role: Literal["device", "reader", "admin", "policy", "responder"]


class Directory(Strict):
    organization: Identifier
    groups: dict[Identifier, Mapping] = Field(min_length=1, max_length=256)

    def plan(self, entry):
        if (
            entry.organization != self.organization
            or len(entry.groups) != len(set(entry.groups))
            or len(entry.devices) != len(set(entry.devices))
            or set(entry.groups) - self.groups.keys()
        ):
            raise ValueError("Invalid directory delivery")
        selected = [self.groups[g] for g in entry.groups]
        roles = {item.role for item in selected if item.role != "device"}
        teams = sorted({item.team for item in selected if item.role == "device"})
        if len(roles) > 1 or len(teams) > 9:
            raise ValueError("Conflicting directory assignments")
        result: dict[str, dict] = {
            "role." + item.team: {"team": item.team, "kind": item.role}
            for item in selected
            if item.role != "device"
        }
        if teams:
            for device in entry.devices:
                result["device." + device] = {
                    "team": teams[0],
                    "kind": "device",
                    "peers": teams[1:],
                }
        return result


def provision(dsn, federation, directory: Directory, entry: Entry, subject: bytes, persist):
    org = federation.organization
    if org != entry.organization:
        raise ValueError("Organization mismatch")
    desired = directory.plan(entry)
    binding = federation.binding(entry.subject)
    ref = _reference(org, subject)
    fingerprint = hashlib.sha256(encoded(desired)).digest()
    with psycopg.connect(dsn) as db:
        for key in (ref, binding):
            _binding_lock(db, org, key)
        row = db.execute(
            """SELECT subject,generation,fingerprint,grants FROM directory_state
        WHERE organization=%s AND binding=%s FOR UPDATE""",
            (org, binding),
        ).fetchone()
        if row and (
            row[0] != ref
            or row[1] > entry.generation
            or (row[1] == entry.generation and row[2] != fingerprint)
        ):
            raise ValueError("Stale or conflicting directory delivery")
        old = row[3] if row else {}
        teams = {a["team"] for a in [*desired.values(), *old.values()]}
        for team in sorted(teams):
            lock_team(db, (org, team))
        if (
            not row
            and db.execute(
                """SELECT 1 FROM principals WHERE organization=%s AND active AND external_subject=%s
        UNION SELECT 1 FROM report_subjects s JOIN principals p ON (p.organization,p.team,p.id)=(s.organization,s.team,s.device)
        WHERE s.organization=%s AND s.subject=%s AND p.active""",
                (org, binding, org, ref),
            ).fetchone()
        ):
            raise ValueError("Revoke legacy grants before taking ownership")
        grants = {}
        removed = 0
        for key, item in old.items():
            team = item["team"]
            if desired.get(key) == {k: v for k, v in item.items() if k != "id"}:
                if not db.execute(
                    "SELECT 1 FROM principals WHERE organization=%s AND team=%s AND id=%s AND active",
                    (org, team, item["id"]),
                ).fetchone():
                    raise ValueError("Explicitly revoked grant")
                grants[key] = item
            else:
                removed += db.execute(
                    """WITH RECURSIVE tree(id) AS (
                    SELECT %s::text UNION SELECT a.device FROM agent_registrations a JOIN tree t ON t.id=a.parent
                    WHERE a.organization=%s AND a.team=%s)
                    UPDATE principals SET active=false WHERE organization=%s AND team=%s AND active AND id IN (SELECT id FROM tree)""",
                    (item["id"], org, team, org, team),
                ).rowcount
        tokens = {}
        for key, item in desired.items():
            if key in grants:
                continue
            name = "dir-" + secrets.token_hex(16)
            team = item["team"]
            device = item["kind"] == "device"
            token = secrets.token_urlsafe(32)
            db.execute(
                """INSERT INTO principals(organization,team,id,kind,token_digest,external_subject)
                VALUES(%s,%s,%s,%s,%s,%s)""",
                (
                    org,
                    team,
                    name,
                    item["kind"],
                    digest(token) if device else None,
                    None if device else binding,
                ),
            )
            if device:
                db.execute(
                    "INSERT INTO report_subjects(organization,team,device,subject) VALUES(%s,%s,%s,%s)",
                    (org, team, name, ref),
                )
                for peer in item["peers"]:
                    db.execute(
                        "INSERT INTO device_layers(organization,team,device,peer) VALUES(%s,%s,%s,%s)",
                        (org, team, name, peer),
                    )
                tokens[name] = token
            grants[key] = {**item, "id": name}
        db.execute(
            """INSERT INTO directory_state(organization,binding,subject,generation,fingerprint,grants)
            VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT(organization,binding) DO UPDATE SET
            generation=excluded.generation,fingerprint=excluded.fingerprint,grants=excluded.grants""",
            (org, binding, ref, entry.generation, fingerprint, Jsonb(grants)),
        )
        for name, token in tokens.items():
            persist(name, token)
    return {"grants": grants, "issued": len(tokens), "revoked": removed}


def keycloak_entry(federation, directory: Directory, entry: Entry, token: str, ca_file=None):
    """Read one direct membership snapshot from the provisioner's pinned realm."""
    import re
    from urllib.parse import urlsplit
    from uuid import UUID

    from ..client import Client

    issuer = urlsplit(federation.issuer)
    if (
        federation.profile != "keycloak"
        or not re.fullmatch(r"/realms/[a-zA-Z0-9_-][a-zA-Z0-9._-]*", issuer.path)
        or str(UUID(entry.subject)) != entry.subject
        or entry.groups
        or federation.organization != directory.organization
        or directory.organization != entry.organization
    ):
        raise ValueError("Expected Keycloak realm, matching org and unpopulated groups")
    client = Client(f"https://{issuer.netloc}", token, ca_file=ca_file)
    user = "/admin" + issuer.path + "/users/" + entry.subject

    def active():
        row = client.request("GET", user)
        if (
            not isinstance(row, dict)
            or row.get("id") != entry.subject
            or type(row.get("enabled")) is not bool
        ):
            raise ValueError("Invalid directory identity")
        return row["enabled"]

    if not active():
        return entry

    def memberships():
        ids: set[str] = set()
        while True:
            page = client.request("GET", user + f"/groups?first={len(ids)}&max=128")
            if not isinstance(page, list) or len(page) > 128 or len(ids) + len(page) > 1024:
                raise ValueError("Unexpected group response")
            if not page:
                return ids
            for group in page:
                if (
                    not isinstance(group, dict)
                    or not isinstance(group.get("id"), str)
                    or not group["id"]
                    or group["id"] in ids
                ):
                    raise ValueError("Invalid or repeated group")
                ids.add(group["id"])

    initial = memberships()
    if initial != memberships() or not active():
        raise ValueError("Directory changed during provisioning")
    return Entry.model_validate(
        entry.model_dump() | {"groups": sorted(initial & directory.groups.keys())}
    )
