from datetime import UTC, datetime
from uuid import uuid4

import pytest

pytest.importorskip("fastapi")
from gjallarhorn.event import Event
from gjallarhorn.policy import Policy
from gjallarhorn.server.audit import matches

TEAM = b'''revision = "both"
[[rules]]
id = "status"
command = "git status"
effect = "allow"
[[rules]]
id = "freeze"
command = "git status"
effect = "deny"'''


def event(**changes):
    return Event.model_validate(
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "request_id": str(uuid4()),
            "organization": "demo",
            "team": "A",
            "device": "one",
            "source": "claude_code",
            "kind": "shell.exec",
            "mode": "enforce",
            "revision": "both",
            "rule_id": "freeze",
            "verdict": "deny",
            "reason": "matched",
            "response": "block",
            **changes,
        }
    )


def test_historical_claim_must_match_winning_rule():
    policy = Policy.parse(TEAM)
    assert matches(event(), policy, None)
    assert not matches(event(rule_id="status", verdict="allow", response="continue"), policy, None)
    assert not matches(event(rule_id="absent"), policy, None)


def test_same_id_requires_correct_layer_even_for_same_verdict():
    baseline = Policy.parse(
        b'''revision="org"
[[rules]]
id="freeze"
command="git status"
effect="deny"''',
        deny_only=True,
    )
    team = Policy.parse(TEAM)
    assert not matches(event(baseline_revision="org"), team, baseline)
    assert matches(event(reason="organization_deny", baseline_revision="org"), team, baseline)


@pytest.mark.parametrize(
    "reason,revision",
    [("invalid_event", "both"), ("invalid_policy", "both"), ("engine_failure", None)],
)
def test_failure_stage_matches_available_revision(reason, revision):
    with pytest.raises(ValueError):
        event(reason=reason, revision=revision, rule_id=None, verdict="error")
