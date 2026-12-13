"""Plan one team publication against the exact policy layers seen by an admin."""

import hashlib
import secrets
from dataclasses import asdict, replace
from pathlib import Path

from .bundle import encoded
from .local import read_limited
from .policy import Mode, Policy, label
from .simulation import load_cases, simulate


def state_digest(state: dict) -> str:
    return hashlib.sha256(b"gjallarhorn:policy-state:v1\0" + encoded(state)).hexdigest()


def plan(client, team: str, candidate: Path, cases: Path, mode: Mode, apply: str | None) -> dict:
    path = f"/v1/teams/{label(team)}/policy"
    state = client.request("GET", path + "/context")
    if state["team"] != team:
        raise ValueError("Unexpected team")
    organization = label(state["organization"])
    generation = state["generation"]
    layer = state.get("baseline")
    baseline = Policy.parse(layer["policy"].encode(), deny_only=True) if layer else None
    # An empty revision is an internal sentinel outside the allowed identifier syntax.
    current = Policy.parse(state["policy"].encode()) if generation else Policy("", ())
    raw = read_limited(candidate)
    proposed = Policy.parse(raw)
    if current.revision == proposed.revision:
        raise ValueError("Choose a fresh revision")
    corpus = load_cases(cases, typed=True)
    report = simulate(
        replace(current, baseline=baseline), replace(proposed, baseline=baseline), corpus, mode
    )
    if not generation:
        report["current"] = None
    report.update(
        organization=organization,
        team=team,
        generation=generation,
        baseline_generation=layer["generation"] if layer else 0,
        applied=False,
        plan=None,
    )
    if report["summary"]["mismatches"] or report["coverage"]["uncovered_new_allows"]:
        return report
    # Bind the actual candidate, case inputs, labels and observed verdicts.
    # Only the policy and the state precondition are sent in the PUT.
    context = state_digest(state)
    body = {
        "expected_generation": generation,
        "expected_state": context,
        "policy": raw.decode(),
    }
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
        report["publication"] = client.request("PUT", path, body)
        report["applied"] = True
    return report
