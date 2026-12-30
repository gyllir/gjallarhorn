# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Validate historical rule claims without receiving the original action."""

import logging
import re
from dataclasses import replace

from fastapi import HTTPException

from .. import shell
from ..actions import Bash, PowerShell
from ..catalog import recognized
from ..event import Event
from ..patterns import Pattern
from ..policy import Decision, Mode, Policy, Verdict

# Classes whose detectors gained matches in 0.5.0a5.
# Replay cannot tell which spelling an older device already recognized.
_WIDENED = frozenset(
    {
        "cluster.namespace",
        "cluster.pod",
        "cluster.volume",
        "cluster.workload",
        "code.embedded",
        "database.drop",
        "database.truncate",
        "file.pipeline",
        "file.remove",
        "file.secret",
        "file.ssh",
        "file.system",
        "network.download",
        "network.execute",
        "network.upload",
        "ownership.recursive",
        "python.install",
    }
)
_FORWARDS = re.compile(
    r"(?:^|[;&|\n])\s*(?:sudo\s+)?(?:ssh|watch|parallel|find|cmd|powershell|pwsh)\b"
)


def matches(event: Event, team: Policy, baseline: Policy | None) -> bool:
    # The rule supplies a representative action, including a denied fragment.
    # Re-evaluate it to account for precedence and overlapping rules in either layer.
    source = baseline if event.reason in ("organization_deny", "organization_class") else team
    if event.reason in ("class_rule", "organization_class"):
        return bool(source and (event.rule_id, Verdict(event.verdict)) in source.class_rules)
    if not source:
        return False
    rule = next((r for r in source.rules if r.id == event.rule_id), None)
    if not rule:
        return False
    if isinstance(rule.action, Pattern):
        # The event omits the path and the tool, so precedence cannot be checked.
        reason = "review_rule" if rule.effect is Verdict.REVIEW else "matched"
        return event.kind in rule.action.kinds and (event.verdict, event.reason) == (
            rule.effect,
            "organization_deny" if source is baseline else reason,
        )
    if rule.action.kind != event.kind:
        return False
    policy = replace(team, baseline=baseline)
    expected = Decision(Verdict(event.verdict), event.reason, event.rule_id)
    mode = Mode(event.mode)

    def evaluate(action, policy):
        actual = policy.evaluate(action, mode)
        if actual.reason != "split_required" or not isinstance(action, Bash) or source.version < 2:
            return actual
        # The event omits the spelling. Try the same literal chain without optional spaces.
        chain = shell.parse(action.command)
        if not chain:
            return actual
        compact = chain.steps[0] + "".join(
            op + step for op, step in zip(chain.operators, chain.steps[1:], strict=True)
        )
        actual = policy.evaluate(Bash(compact, action.cwd), mode)
        if actual.reason == "split_required" and event.source in ("claude_powershell", "codex"):
            # The device expands PowerShell aliases before matching rules.
            aliases = {"get-content": "gc", "get-childitem": "ls", "remove-item": "ri"}
            for name, alias in aliases.items():
                if compact.startswith(name + " "):
                    original = alias + compact[len(name) :]
                    return policy.evaluate(PowerShell(original, action.cwd, compact), mode)
        return actual

    def decide(action):
        actual = evaluate(action, policy)
        if rule.effect != expected.verdict or actual.reason not in (
            "organization_class",
            "class_rule",
        ):
            return actual

        widened = _WIDENED
        if isinstance(action, Bash) and _FORWARDS.search(action.command):
            # Before 0.5.0a5 the command inside had no classes of its own.
            widened |= set(recognized(action))
        if actual.rule_id not in widened:
            return actual

        # A single action can now match several classes across multiple policies.
        def without_widened(layer: Policy) -> Policy:
            return replace(
                layer,
                class_rules=tuple(pair for pair in layer.class_rules if pair[0] not in widened),
                layers=tuple(without_widened(peer) for peer in layer.layers),
                baseline=without_widened(layer.baseline) if layer.baseline else None,
            )

        if evaluate(action, without_widened(policy)) != expected:
            return actual
        logging.getLogger("gjallarhorn.audit").warning(
            "class_difference request_id=%s reported=%s current=%s class=%s",
            event.request_id,
            event.verdict,
            actual.verdict,
            actual.rule_id,
        )
        return expected

    actual = decide(rule.action)
    if actual == expected:
        return True
    if (
        rule.effect is Verdict.DENY
        and event.verdict == "deny"
        and actual.verdict is Verdict.DENY
        and actual.reason == event.reason
    ):
        # Older devices selected the last identical denial in the same policy.
        for layer in source.layers or (source,):
            if rule in layer.rules:
                same = [
                    r for r in layer.rules if r.action == rule.action and r.effect is Verdict.DENY
                ]
                if len(same) > 1 and actual.rule_id == same[0].id and rule == same[-1]:
                    return True
    # Another layer's allow can supply the missing cwd or the whole chain
    # containing a reviewed step. Require a witness that wins across all layers.
    if not team.layers or not isinstance(rule.action, Bash):
        return False
    command = rule.action.command
    return any(
        other.effect is Verdict.ALLOW
        and isinstance(other.action, Bash)
        and command in other.action.command
        and decide(other.action) == expected
        for other in team.rules
    )


def authorize(
    db, scope, event: Event, team: Policy, baseline: Policy | None, *, earlier: bool = False
) -> None:
    """Raise ValueError unless this organization policy accepts the signed answer.

    Clients up to v0.4.0a7 did not ask for the review factor on an escalated denial.
    """
    assert event.confirmation and event.confirmation.outcome != "unavailable"
    reviewer = event.confirmation.reviewer
    if not baseline or reviewer not in (baseline.reviewer_keys or ()):
        raise ValueError("Unauthorized reviewer")
    if baseline.personal_review:
        from .store import assigned_reviewers

        if reviewer not in assigned_reviewers(db, scope, event.device, [reviewer]):
            raise ValueError("Reviewer not assigned")
    if event.confirmation.outcome != "confirmed":
        return
    factor = getattr(event.confirmation, "factor", None)
    effective = replace(team, baseline=baseline)
    if effective.needs_receipt(event.verdict, bool(factor)) and not event.receipt_required:
        raise ValueError("Missing receipt requirement")
    if (
        event.reason == "judge_review"
        and event.advice
        and event.advice.status not in ("ok", "cached")
        and (not earlier or effective.outage_configured)
        and effective.outage_mode != "review"
    ):
        raise ValueError("Outage review requirements changed")
    pin = effective.verification(
        event.verdict,
        reviewer,
        "" if earlier and event.reason == "judge_escalation" else event.reason,
        event.denial_explanation,
        rule_id=event.rule_id,
    )
    if pin and (not factor or factor[:66] != pin):
        raise ValueError("Verification required")
    if factor and dict(baseline.factors).get(reviewer) != factor[:66]:
        raise ValueError("Untrusted verification key")


def validate_event(db, scope, event: Event) -> int | None:
    """Return the current organization generation if it no longer accepts the answer."""
    superseded = None
    if not event.revision:
        return None
    row = db.execute(
        """SELECT v.policy FROM revisions v LEFT JOIN limited_revisions c USING(organization,team,generation)
           WHERE v.organization=%s AND v.team=%s AND v.revision=%s
             AND (c.devices IS NULL OR %s=ANY(c.devices))""",
        (*scope, event.revision, event.device),
    ).fetchone()
    if not row:
        raise HTTPException(422, "Unknown revision")
    from .memberships import historical

    team = historical(db, scope, event, Policy.parse(row["policy"].encode()))
    layer = None
    if event.baseline_revision:
        layer = db.execute(
            "SELECT policy FROM baselines WHERE organization=%s AND revision=%s",
            (scope[0], event.baseline_revision),
        ).fetchone()
        if not layer:
            raise HTTPException(422, "Unknown baseline revision")
    baseline = Policy.parse(layer["policy"].encode(), deny_only=True) if layer else None
    if event.confirmation and event.confirmation.outcome != "unavailable":
        try:
            authorize(db, scope, event, team, baseline, earlier=True)
        except ValueError:
            raise HTTPException(422, "Unapproved exception") from None
        # A device cannot establish current authority by citing an old grant.
        current = db.execute(
            "SELECT generation,policy FROM baselines WHERE organization=%s ORDER BY generation DESC LIMIT 1",
            (scope[0],),
        ).fetchone()
        try:
            latest = Policy.parse(current["policy"].encode(), deny_only=True)
            for layer in (baseline, latest):
                authorize(db, scope, event, team, layer)
        except ValueError:
            superseded = current["generation"]
    unmatched = Decision(Verdict(event.verdict), event.reason).unmatched
    if (
        event.reason == "unclassified"
        and unmatched
        and replace(team, baseline=baseline).exception_mode("unclassified") != "review"
    ):
        raise HTTPException(422, "Incomplete analysis must block")
    if event.rule_id or event.advice or event.denial_explanation or unmatched:
        if unmatched or event.reason in ("judge_review", "judge_escalation", "judge_outage"):
            enabled = team.escalates(Mode(event.mode)) and event.source != "kiro_replay"
            # Clients up to v0.4.0a7 asked for one step unless the team set escalate.
            legacy = enabled and unmatched and not (team.judge and team.judge.escalate)
            if (
                team.judge
                and team.judge.required
                and event.advice
                and event.advice.status == "disabled"
            ):
                raise HTTPException(422, "Required judge disabled")
            if (
                enabled
                and not legacy
                and event.advice
                and event.advice.status not in ("ok", "cached")
            ):
                effective = replace(team, baseline=baseline)
                if effective.outage_configured and (effective.outage_mode != "review") != (
                    event.reason == "judge_outage"
                ):
                    raise HTTPException(422, "Unexpected outage routing")
                if effective.outage_mode == "block" and event.confirmation:
                    raise HTTPException(422, "Outage exceptions disabled")
            if enabled == unmatched and not legacy:
                raise HTTPException(422, "Unexpected judge routing")
        if event.denial_explanation and (not team.judge or team.judge.share == "shape"):
            raise HTTPException(422, "Unexpected explanation")
        if event.advice and not team.judge:
            raise HTTPException(422, "Unexpected advice")
        if (
            team.judge
            and team.judge.share == "command"
            and (
                (event.denial_explanation and event.denial_explanation != "disabled")
                or (
                    (team.judge.escalate or not unmatched)
                    and event.advice
                    and event.advice.status != "disabled"
                )
            )
            and (
                not baseline
                or not baseline.command_judge
                or baseline.command_judge.profile != team.judge.profile
            )
        ):
            raise HTTPException(422, "Missing organization command judge approval")
        if event.rule_id and not matches(event, team, baseline):
            raise HTTPException(422, "Invalid match")
    return superseded
