# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Read-only deployment checks. No outbound inference, budget or configuration writes."""

from itertools import combinations
from pathlib import Path

import psycopg
from fastapi import HTTPException
from psycopg.rows import dict_row

from ..control import _credential
from . import gateway, store
from .providers import Registry


def check(dsn: str, registry: Registry):
    issues = []
    inaccessible = []
    for name, source in registry.sources.items():
        if source.key_file:
            try:
                _credential(Path(source.key_file))
            except (ValueError, OSError):
                inaccessible.append(name)
    if inaccessible:
        issues.append("credentials_unavailable")
    org = registry.organization
    result = {
        "organization": org,
        "independent_review": registry.independent_review,
        "credential_errors": sorted(inaccessible),
        "issues": issues,
        "ok": False,
    }
    with psycopg.connect(dsn, row_factory=dict_row, connect_timeout=5) as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        db.execute("SET LOCAL statement_timeout='5s'")
        if not store.schema_current(db):
            issues.append("schema_mismatch")
            return result
        grants = {(a.team, a.id) for a in registry.admins}
        admins = [
            row
            for row in db.execute(
                """SELECT team,id,external_subject FROM principals
            WHERE organization=%s AND active AND kind='admin'""",
                (org,),
            )
            if (row["team"], row["id"]) in grants
        ]
        result["active_admins"] = len(admins)
        missing = grants - {(row["team"], row["id"]) for row in admins}
        hidden = set()
        if missing and gateway._team_scoped(db):
            visible = {
                r["team"]
                for r in db.execute(
                    "SELECT DISTINCT team FROM principals WHERE organization=%s", (org,)
                )
            }
            hidden = {grant for grant in missing if grant[0] not in visible}
            if hidden:
                issues.append("unverifiable_admins")
        if missing - hidden:
            issues.append("unavailable_admins")
        if (
            registry.independent_review
            and not hidden
            and not any(
                a["id"] != b["id"]
                and (
                    a["external_subject"] is None or a["external_subject"] != b["external_subject"]
                )
                for a, b in combinations(admins, 2)
            )
        ):
            issues.append("no_independent_pair")
        record = gateway._head(db, org)
        result["generation"] = record["generation"] if record else 0
        if not record:
            issues.append("no_catalog")
        else:
            if gateway._paused(db, registry, record):
                issues.append("approval_required")
            try:
                gateway.validate_catalog(
                    db, registry, gateway.Catalog.model_validate(record["config"])
                )
            except (ValueError, HTTPException):
                issues.append("invalid_routing")
        if admins:
            pending = gateway._pending(db, registry, admins[0], result["generation"])
            result["proposal"] = (
                "none" if not pending else "stale" if pending["stale"] else "pending"
            )
            if pending and pending["stale"]:
                issues.append("stale_proposal")
            elif pending:
                try:
                    update = gateway.Update(
                        expected_generation=pending["base_generation"], config=pending["config"]
                    )
                    gateway.validate_catalog(db, registry, update.config)
                    if not hidden and not any(
                        row and row["independent"]
                        for row in (
                            gateway._pending(db, registry, admin, result["generation"])
                            for admin in admins
                        )
                    ):
                        raise ValueError("No independent reviewer")
                except (ValueError, HTTPException):
                    issues.append("invalid_proposal")
    return {**result, "ok": not issues}
