# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Offline regression checks for proposed policies. All commands are inert strings."""

import re
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path

from . import shell
from .actions import Action, FileEdit, FilePatch, FileWrite, parse_action
from .local import read_limited
from .patterns import Pattern
from .policy import (
    SHELL_WARNING,
    Bash,
    Decision,
    JudgeRequest,
    MinimumError,
    Mode,
    Policy,
    Verdict,
    label,
)


@dataclass(frozen=True)
class Case:
    id: str
    action: Action
    expected: Verdict

    @property
    def command(self) -> str:
        if not isinstance(self.action, Bash) or self.action.cwd is not None:
            raise ValueError("Expected a command-only corpus")
        return self.action.command


def load_cases(path: Path, *, typed: bool = False) -> list[Case]:
    return parse_cases(read_limited(path), typed=typed)


def parse_cases(raw: bytes, *, typed: bool) -> list[Case]:
    if len(raw) > 1024 * 1024:
        raise ValueError("Corpus too large")
    data = tomllib.loads(raw.decode("utf-8"))
    if set(data) != {"cases"} or not isinstance(data["cases"], list) or not data["cases"]:
        raise ValueError("Expected at least one test case")
    cases = []
    ids = set()
    actions = set()
    for item in data["cases"]:
        if not isinstance(item, dict):
            raise TypeError("Invalid case")
        action: Action
        if set(item) == {"id", "command", "expected"}:
            action = Bash(item["command"])
        elif typed and set(item) == {"id", "action", "expected"}:
            action = parse_action(item["action"])
        else:
            raise ValueError("Invalid fields")
        case = Case(label(item["id"]), action, Verdict(item["expected"]))
        if case.expected is Verdict.ERROR or case.id in ids or case.action in actions:
            raise ValueError("Invalid or duplicate test case")
        ids.add(case.id)
        actions.add(case.action)
        cases.append(case)
    return cases


def compact(action: Bash) -> Bash:
    """The same literal chain without optional spaces. It can fit a length limit."""
    chain = shell.parse(action.command)
    if not chain:
        return action
    steps = zip(chain.operators, chain.steps[1:], strict=True)
    return Bash(chain.steps[0] + "".join(op + step for op, step in steps), action.cwd)


def _spaced(action: Action) -> Action:
    """The shortest spelling of a chain that differs from the compact one."""
    if not isinstance(action, Bash):
        return action
    return Bash(re.sub(r"&&|\|\||[|;]", r"\g<0> ", action.command, count=1), action.cwd)


def _variants(action: Action | Pattern, version: int) -> tuple[Action, ...]:
    """Inputs of one rule that limits and classes can decide differently."""
    if isinstance(action, Pattern):
        example = action.example()
        if isinstance(example, FileWrite):
            path, digest = example.path, example.sha256
            return example, FileEdit(path, digest), FilePatch((path,), digest)
        return (example,)
    # Version 1 compares the exact text. Another spacing can belong to another rule.
    return (action, compact(action)) if isinstance(action, Bash) and version >= 2 else (action,)


def subjects(*policies: Policy) -> dict[Action, tuple[Action, ...]]:
    """One input per rule with its variants. Report a change of the rule only once."""
    found: dict[Action, tuple[Action, ...]] = {}
    for policy in policies:
        for layer in filter(None, (policy, policy.baseline)):
            for rule in layer.rules:
                variants = _variants(rule.action, layer.version)
                # Policies of both versions can contain the same command. Keep every spelling.
                if len(variants) > len(found.get(variants[0], ())):
                    found[variants[0]] = variants
    # A spelling with a rule of its own does not stand for another rule. One more space does.
    return {
        action: (
            action,
            *(
                v
                for own in variants[1:]
                if (v := _spaced(own) if own in found else own) not in found
            ),
        )
        for action, variants in found.items()
    }


def notable(changes: list[tuple[Decision, Decision]]) -> tuple[Decision, Decision]:
    """One change stands for a rule. Never let a stricter one hide a new allow."""
    return max(changes, key=lambda change: change[1].verdict is Verdict.ALLOW)


def _result(before: Decision, after: Decision) -> tuple[Verdict, Verdict]:
    """What a labeled spelling stands for. An expected allow covers every way to it."""
    allowed = after.verdict is Verdict.ALLOW
    return (after if allowed else before).verdict, after.verdict


def effective(policy: Policy) -> dict[Action, Decision]:
    return {action: policy.evaluate(action) for action in subjects(policy)}


def _judge(request: JudgeRequest | None) -> dict | None:
    if request is None:
        return None
    result: dict = {"profile": request.profile, "share": request.share}
    if request.shadow:
        result["shadow"] = True
    if request.required:
        result["required"] = True
    if request.share != "shape" and request.escalate is not None:
        result["escalate"] = request.escalate
    return result


def _interventions(rows: list[dict]) -> dict:
    """Compare pre-confirmation blocks without interpreting them as executions."""
    routine = [r for r in rows if r["expected"] == Verdict.ALLOW]
    critical = [r for r in rows if r["expected"] == Verdict.DENY]
    return {
        "expected_allow": len(routine),
        "blocked_before": sum(r["before_response"] == "block" for r in routine),
        "blocked_after": sum(r["after_response"] == "block" for r in routine),
        "unmatched_after": [
            r["case"]
            for r in routine
            if r["after_reason"] in ("no_match", "judge_review", "judge_outage")
            or (r["after_reason"] == "unclassified" and r["after"] == Verdict.REVIEW)
        ],
        "expected_deny": len(critical),
        "weaker_than_deny": [r["case"] for r in critical if r["after"] != Verdict.DENY],
    }


def _review_settings(policy: Policy):
    return {
        "rules": {rule.id: rule.confirmation for rule in policy.rules if rule.confirmation},
        "exceptions": dict(policy.exceptions),
        "max_command_chars": policy.max_command_chars,
        "receipt_mode": policy.receipt_mode,
        **({"shell_check": policy.shell_parser} if policy.requires_shell_check else {}),
        **({"judge_outage": policy.outage_mode} if policy.may_escalate else {}),
    }


def simulate(current: Policy, candidate: Policy, cases: list[Case], mode: Mode) -> dict:
    candidate.check_mode(mode)
    if candidate.revision == current.revision and current != candidate:
        raise ValueError("Revision reused for different rules")

    try:
        current.check_mode(mode)
        refused = None
    except MinimumError:
        # A device with this policy blocks in this mode before it looks at the action.
        refused = Decision(Verdict.ERROR, "minimum_mode")

    def preview(policy: Policy, action: Action) -> Decision:
        if refused and policy is current:
            return refused
        # Without a model response, apply the effective outage setting.
        return policy.route(policy.evaluate(action, mode), mode)

    labeled = {case.action for case in cases}
    candidate_inputs = {rule.action for rule in candidate.rules}
    uncovered = []
    # A case stands for a wider rule only if the same rules decide it before and after.
    shown = {(preview(current, action), preview(candidate, action)) for action in labeled}
    layers = [p for policy in (current, candidate) for p in (policy, policy.baseline) if p]
    exact = {rule.action for p in layers for rule in p.rules}
    for subject, variants in subjects(current, candidate).items():
        # A case for one spelling also stands for another one with the same result.
        known = {
            _result(preview(current, action), preview(candidate, action))
            for action in variants
            if action in labeled
        }
        changes = []
        for action in variants:
            before = preview(current, action)
            after = preview(candidate, action)
            # A v2 allow can also accept spacing variants that v1 did not.
            expanded = (
                current.version == 1
                and candidate.version >= 2
                and isinstance(action, Bash)
                and action in candidate_inputs
                and after.verdict is Verdict.ALLOW
            )
            if (
                (before.verdict != after.verdict or expanded)
                and _result(before, after) not in known
                and (subject in exact or (before, after) not in shown)
            ):
                changes.append((before, after))
        if changes:
            before, after = notable(changes)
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
        before, after = preview(current, case.action), preview(candidate, case.action)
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
    previous, proposed = _review_settings(current), _review_settings(candidate)
    earlier = {rule.id: rule for rule in current.rules}
    moved = [
        rule.id
        for rule in candidate.rules
        if (old := earlier.get(rule.id))
        and old.action != rule.action
        and (old.confirmation or rule.confirmation)
    ]
    if moved:
        # The rules keep their names. Do not copy the commands.
        previous["changed_actions"], proposed["changed_actions"] = [], moved
    return {
        **(
            {"classes": {"before": dict(current.class_rules), "after": dict(candidate.class_rules)}}
            if current.class_rules or candidate.class_rules
            else {}
        ),
        **(
            {
                "confirmation": {
                    "before": dict(current.confirmation),
                    "after": dict(candidate.confirmation),
                }
            }
            if current.confirmation or candidate.confirmation
            else {}
        ),
        **(
            {"review_settings": {"before": previous, "after": proposed}}
            if previous != proposed
            else {}
        ),
        **({"indirect_warning": warning} if (warning := candidate.indirect_warning()) else {}),
        **({"shell_warning": SHELL_WARNING} if candidate.requires_shell_check else {}),
        "current": current.revision,
        "interventions": _interventions(results),
        "judge": {
            "before": _judge(current.judge),
            "after": _judge(candidate.judge),
        },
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
        replace(Policy.parse(read_limited(candidate), new=True), baseline=organization),
        load_cases(cases, typed=True),
        mode,
    )
