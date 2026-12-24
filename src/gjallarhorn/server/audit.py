# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Validate historical rule claims without receiving the original action."""

from dataclasses import replace

from fastapi import HTTPException

from ..event import Event
from ..policy import Decision, Policy, Verdict


def matches(event: Event, team: Policy, baseline: Policy | None) -> bool:
    # The rule supplies a representative action, including a denied fragment.
    # Re-evaluate it to account for precedence and overlapping rules in either layer.
    source = baseline if event.reason in ("organization_deny", "organization_class") else team
    if event.reason in ("class_rule", "organization_class"):
        return bool(source and (event.rule_id, Verdict(event.verdict)) in source.class_rules)
    if not source:
        return False
    rule = next((r for r in source.rules if r.id == event.rule_id), None)
    if not rule or rule.action.kind != event.kind:
        return False
    actual = replace(team, baseline=baseline).evaluate(rule.action)
    return actual == Decision(Verdict(event.verdict), event.reason, event.rule_id)


def validate_event(db, scope, event: Event) -> None:
    if not event.revision:
        return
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
        reviewer = event.confirmation.reviewer
        if not baseline or reviewer not in (baseline.reviewer_keys or ()):
            raise HTTPException(422, "Unauthorized reviewer")
        # A device cannot establish current authority by citing an old grant.
        current = db.execute(
            "SELECT policy FROM baselines WHERE organization=%s ORDER BY generation DESC LIMIT 1",
            (scope[0],),
        ).fetchone()
        latest = Policy.parse(current["policy"].encode(), deny_only=True) if current else None
        if not latest or reviewer not in (latest.reviewer_keys or ()):
            raise HTTPException(422, "Unauthorized reviewer")
        if baseline.personal_review or latest.personal_review:
            from .store import assigned_reviewers

            if reviewer not in assigned_reviewers(db, scope, event.device, [reviewer]):
                raise HTTPException(422, "Reviewer not assigned")
        if event.confirmation.outcome == "confirmed":
            factor = getattr(event.confirmation, "factor", None)
            try:
                if (
                    replace(team, baseline=baseline).needs_receipt(event.verdict, bool(factor))
                    and not event.receipt_required
                ):
                    raise ValueError("Missing receipt requirement")
                for layer in (baseline, latest):
                    effective = replace(team, baseline=layer)
                    if (
                        event.reason == "judge_review"
                        and event.advice
                        and event.advice.status not in ("ok", "cached")
                        and effective.outage_mode != "review"
                    ):
                        raise ValueError("Outage review requirements changed")
                    pin = effective.verification(
                        event.verdict,
                        reviewer,
                        event.reason,
                        event.denial_explanation,
                        rule_id=event.rule_id,
                    )
                    if pin and (not factor or factor[:66] != pin):
                        raise ValueError("Verification required")
                    if factor and dict(layer.factors).get(reviewer) != factor[:66]:
                        raise ValueError("Untrusted verification key")
            except ValueError:
                raise HTTPException(422, "Unapproved exception") from None
    unmatched = Decision(Verdict(event.verdict), event.reason).unmatched
    if (
        event.reason == "unclassified"
        and unmatched
        and replace(team, baseline=baseline).exception_mode("unclassified") != "review"
    ):
        raise HTTPException(422, "Incomplete analysis must block")
    if event.rule_id or event.advice or event.denial_explanation or unmatched:
        if unmatched or event.reason in ("judge_review", "judge_escalation", "judge_outage"):
            enabled = bool(team.judge and team.judge.escalate and event.source != "kiro_replay")
            if (
                team.judge
                and team.judge.required
                and event.advice
                and event.advice.status == "disabled"
            ):
                raise HTTPException(422, "Required judge disabled")
            if enabled and event.advice and event.advice.status not in ("ok", "cached"):
                effective = replace(team, baseline=baseline)
                if (effective.outage_mode != "review") != (event.reason == "judge_outage"):
                    raise HTTPException(422, "Unexpected outage routing")
                if effective.outage_mode == "block" and event.confirmation:
                    raise HTTPException(422, "Outage exceptions disabled")
            if enabled == unmatched:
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
                or (team.judge.escalate and event.advice and event.advice.status != "disabled")
            )
            and (
                not baseline
                or not baseline.command_judge
                or baseline.command_judge.profile != team.judge.profile
            )
        ):
            raise HTTPException(422, "Missing organization command judge approval")
        if not event.rule_id:
            return
        if not matches(event, team, baseline):
            raise HTTPException(422, "Invalid match")
