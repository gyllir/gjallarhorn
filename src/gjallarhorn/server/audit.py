"""Validate historical rule claims without receiving the original action."""

from dataclasses import replace

from fastapi import HTTPException

from ..event import Event
from ..policy import Decision, Policy, Verdict


def matches(event: Event, team: Policy, baseline: Policy | None) -> bool:
    # The rule supplies a representative action, including a denied fragment.
    # Re-evaluate it to account for precedence and overlapping rules in either layer.
    source = baseline if event.reason == "organization_deny" else team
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
    layer = None
    if event.baseline_revision:
        layer = db.execute(
            "SELECT policy FROM baselines WHERE organization=%s AND revision=%s",
            (scope[0], event.baseline_revision),
        ).fetchone()
        if not layer:
            raise HTTPException(422, "Unknown baseline revision")
    if event.rule_id or event.advice:
        team = Policy.parse(row["policy"].encode())
        if event.advice and not team.judge:
            raise HTTPException(422, "Unexpected advice")
        if not event.rule_id:
            return
        baseline = Policy.parse(layer["policy"].encode(), deny_only=True) if layer else None
        if not matches(event, team, baseline):
            raise HTTPException(422, "Invalid match")
