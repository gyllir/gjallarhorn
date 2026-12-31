# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Plan one team publication against the exact policy layers seen by an admin."""

import hashlib
import secrets
from dataclasses import asdict, replace
from pathlib import Path
from uuid import UUID

from .bundle import encoded
from .canary import Canary, check_devices
from .local import read_limited
from .policy import Mode, Policy, label
from .simulation import parse_cases, simulate


def state_digest(state: dict) -> str:
    return hashlib.sha256(b"gjallarhorn:policy-state:v1\0" + encoded(state)).hexdigest()


def plan(
    client,
    team: str,
    candidate: Path,
    cases: Path,
    mode: Mode,
    apply: str | None,
    *,
    devices: list[str] | None = None,
    rollback: Path | None = None,
) -> dict:
    if bool(devices) != bool(rollback):
        raise ValueError("Supply both canary devices and rollback policy")
    spec = (
        Canary(devices=devices, rollback=read_limited(rollback).decode())
        if devices and rollback
        else None
    )
    return plan_bytes(
        client, team, read_limited(candidate), read_limited(cases), mode, apply, canary=spec
    )


def plan_bytes(
    client,
    team: str,
    raw: bytes | None,
    cases: bytes,
    mode: Mode,
    apply: str | None,
    *,
    proposal: UUID | None = None,
    base_digest: str | None = None,
    canary: Canary | None = None,
) -> dict:
    root = f"/v1/teams/{label(team)}"
    path = root + "/policy"
    state = client.request("GET", path + "/context")
    if state.get("rollout_id"):
        raise ValueError("Finish the current rollout first")
    if state["team"] != team:
        raise ValueError("Unexpected team")
    organization = label(state["organization"])
    generation = state["generation"]
    layer = state.get("baseline")
    baseline = Policy.parse(layer["policy"].encode(), deny_only=True) if layer else None
    # An empty revision is an internal sentinel outside the allowed identifier syntax.
    current = Policy.parse(state["policy"].encode()) if generation else Policy("", ())
    context = state_digest(state)
    if base_digest is not None and context != base_digest:
        raise ValueError("Reload the current policy")
    action = "propose" if state.get("review", {}).get("required") else "publish"
    if proposal is not None:
        if raw is not None or canary is not None:
            raise ValueError("Cannot replace a proposal")
        row = client.request("GET", f"{root}/proposals/{proposal}")
        if (
            row["status"] != "pending"
            or row["base_digest"] != context
            or row["id"] != str(proposal)
        ):
            raise ValueError("Stale proposal")
        raw = row["policy"].encode()
        if row.get("canary"):
            canary = Canary.model_validate(row["canary"])
        action = "approve"
    if raw is None or len(raw) > 1024 * 1024:
        raise ValueError("Expected bounded policy")
    proposed = Policy.parse(raw, new=True)
    if current.revision == proposed.revision:
        raise ValueError("Choose a fresh revision")
    corpus = parse_cases(cases, typed=True)
    report = simulate(
        replace(current, baseline=baseline), replace(proposed, baseline=baseline), corpus, mode
    )
    if canary:
        report["canary"] = canary.verify(current, proposed.revision)
        devices = client.request("GET", root + "/devices")
        check_devices(canary.devices, {d["id"] for d in devices if d["active"]})
    if not generation:
        report["current"] = None
    report.update(
        organization=organization,
        team=team,
        generation=generation,
        baseline_generation=layer["generation"] if layer else 0,
        action=action,
        proposal_id=str(proposal) if proposal else None,
        applied=False,
        plan=None,
    )
    if report["summary"]["mismatches"] or report["coverage"]["uncovered_new_allows"]:
        return report
    # Bind the actual candidate, case inputs, labels and observed verdicts.
    # The labeled cases stay local. The server receives the publication and its preconditions.
    body = {
        "expected_generation": generation,
        "expected_state": context,
        "policy": raw.decode(),
    }
    if canary:
        body["canary"] = canary.model_dump()
    review = {
        "server": client.origin,
        "body": body,
        "cases": [[c.id, c.action.kind, asdict(c.action), c.expected] for c in corpus],
        "report": report,
    }
    fingerprint = hashlib.sha256(b"gjallarhorn:plan:v1\0" + encoded(review)).hexdigest()
    report["plan"] = fingerprint
    if apply is not None:
        if not secrets.compare_digest(fingerprint, apply):
            raise ValueError("Plan mismatch")
        if proposal is not None:
            report["publication"] = client.request(
                "POST",
                f"{root}/proposals/{proposal}/decision",
                {
                    "decision": "approved",
                    "expected_state": context,
                    **({"canary_digest": report["canary"]["digest"]} if canary else {}),
                },
            )
        elif action == "propose":
            report["proposal"] = client.request("POST", root + "/proposals", body)
        else:
            report["publication"] = client.request("PUT", path, body)
        report["applied"] = True
    return report
