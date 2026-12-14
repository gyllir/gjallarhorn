# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Only provisioners select additional policies. Never trust a client team list."""

from fastapi import HTTPException

from ..bundle import with_peers
from ..policy import Policy


def names(db, scope, device):
    return [
        r["peer"]
        for r in db.execute(
            """SELECT peer FROM device_layers WHERE organization=%s AND team=%s AND device=%s ORDER BY peer COLLATE "C" """,
            (*scope, device),
        )
    ]


def active(db, scope, device, row):
    peers = {}
    for name in names(db, scope, device):
        # Canary cohorts are scoped to a team's own device namespace.
        layer = db.execute(
            """SELECT v.generation,v.revision,v.policy FROM revisions v
         LEFT JOIN limited_revisions c USING (organization,team,generation)
         WHERE v.organization=%s AND v.team=%s AND c.devices IS NULL
         ORDER BY v.generation DESC LIMIT 1""",
            (scope[0], name),
        ).fetchone()
        if not layer:
            raise HTTPException(409, "Additional policy missing")
        peers[name] = layer
    if peers:
        try:
            with_peers(Policy.parse(row["policy"].encode()), scope[1], peers)
        except ValueError:
            raise HTTPException(409, "Incompatible team policies") from None
    return peers


def historical(db, scope, event, primary):
    teams = names(db, scope, event.device)
    generations = event.peer_generations or []
    if len(teams) != len(generations) or (teams and event.mode not in ("guard", "enforce")):
        raise HTTPException(422, "Incorrect membership scope")
    peers = {}
    for name, generation in zip(teams, generations, strict=True):
        if not 1 <= generation < 2**63:
            raise HTTPException(422, "Invalid peer generation")
        row = db.execute(
            """SELECT v.generation,v.revision,v.policy FROM revisions v
         LEFT JOIN limited_revisions c USING (organization,team,generation)
         WHERE v.organization=%s AND v.team=%s AND v.generation=%s AND c.devices IS NULL""",
            (scope[0], name, generation),
        ).fetchone()
        if not row:
            raise HTTPException(422, "Unknown peer generation")
        peers[name] = row
    try:
        return with_peers(primary, scope[1], peers) if peers else primary
    except ValueError:
        raise HTTPException(422, "Incompatible policies") from None
