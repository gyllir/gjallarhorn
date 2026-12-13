"""Offline regression checks for proposed policies. All commands are inert strings."""

import tomllib
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path

from .local import read_limited
from .policy import Bash, Decision, Mode, Policy, Rule, Verdict, label


@dataclass(frozen=True)
class Case:
    id: str
    action: Bash
    expected: Verdict


def load_cases(path: Path) -> list[Case]:
    data = tomllib.loads(read_limited(path).decode("utf-8"))
    if set(data) != {"cases"} or not isinstance(data["cases"], list) or not data["cases"]:
        raise ValueError("Expected at least one test case")
    cases = []
    ids = set()
    actions = set()
    for item in data["cases"]:
        if not isinstance(item, dict) or set(item) != {"id", "command", "expected"}:
            raise ValueError("Invalid case")
        case = Case(label(item["id"]), Bash(item["command"]), Verdict(item["expected"]))
        if case.expected is Verdict.ERROR or case.id in ids or case.action in actions:
            raise ValueError("Invalid or duplicate test case")
        ids.add(case.id)
        actions.add(case.action)
        cases.append(case)
    return cases


def effective(policy: Policy) -> dict[Bash, Decision]:
    """Evaluate every exact string with the live engine in linear total work."""
    # Rules for another string cannot affect this action in the exact-match
    # language. Keep each group's original order and both policy layers.
    team: dict[Bash, list[Rule]] = defaultdict(list)
    org: dict[Bash, list[Rule]] = defaultdict(list)
    for rule in policy.rules:
        team[rule.action].append(rule)
    if policy.baseline:
        for rule in policy.baseline.rules:
            org[rule.action].append(rule)
    result = {}
    for action in dict.fromkeys((*team, *org)):
        layer = None
        if policy.baseline and action in org:
            layer = replace(policy.baseline, rules=tuple(org[action]))
        scoped = replace(policy, rules=tuple(team.get(action, ())), baseline=layer)
        result[action] = scoped.evaluate(action)
    return result


def simulate(current: Policy, candidate: Policy, cases: list[Case], mode: Mode) -> dict:
    if candidate.revision == current.revision and current != candidate:
        raise ValueError("Revision reused for different rules")

    previous = effective(current)
    proposed = effective(candidate)
    unknown = Decision(Verdict.REVIEW, "no_match")
    labeled = {case.action for case in cases}
    uncovered = []
    for action in dict.fromkeys((*previous, *proposed)):
        if action in labeled:
            continue
        before = previous.get(action, unknown)
        after = proposed.get(action, unknown)
        if before.verdict != after.verdict:
            uncovered.append(
                {
                    "before": before.verdict,
                    "after": after.verdict,
                    "before_rule": before.rule_id,
                    "after_rule": after.rule_id,
                }
            )

    results = []
    for case in cases:
        before = previous.get(case.action, unknown)
        after = proposed.get(case.action, unknown)
        results.append(
            {
                "case": case.id,
                "expected": case.expected,
                "before": before.verdict,
                "after": after.verdict,
                "before_rule": before.rule_id,
                "after_reason": after.reason,
                "after_rule": after.rule_id,
                "before_response": before.response(mode),
                "after_response": after.response(mode),
            }
        )

    mismatches = [r for r in results if r["after"] != r["expected"]]
    return {
        "current": current.revision,
        "baseline": candidate.baseline.revision if candidate.baseline else None,
        "candidate": candidate.revision,
        "mode": mode,
        "summary": {
            "cases": len(results),
            "verdict_changes": sum(r["before"] != r["after"] for r in results),
            "response_changes": sum(r["before_response"] != r["after_response"] for r in results),
            "new_allows": sum(
                r["before"] != Verdict.ALLOW and r["after"] == Verdict.ALLOW for r in results
            ),
            "unexpected_allows": sum(r["after"] == Verdict.ALLOW for r in mismatches),
            "mismatches": len(mismatches),
        },
        "coverage": {
            "uncovered_changes": uncovered,
            "uncovered_new_allows": [
                row["after_rule"] for row in uncovered if row["after"] == Verdict.ALLOW
            ],
        },
        "results": results,
    }


def compare_files(
    current: Path, candidate: Path, cases: Path, mode: Mode, baseline: Path | None = None
) -> dict:
    organization = Policy.parse(read_limited(baseline), deny_only=True) if baseline else None
    return simulate(
        replace(Policy.parse(read_limited(current)), baseline=organization),
        replace(Policy.parse(read_limited(candidate)), baseline=organization),
        load_cases(cases),
        mode,
    )
