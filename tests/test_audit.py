# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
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


@pytest.mark.parametrize(
    "changes",
    [
        {"request_id": "00000000-0000-0000-0000-000000000000"},
        {"timestamp": "2026-01-01T00:00:00"},
        {"source": "kiro_replay", "mode": "delegate", "reason": "unsupported_mode"},
        {"response": "approve"},
        {"revision": None, "baseline_revision": "org"},
        {"revision": None},
        {"rule_id": None},
        {"verdict": "review", "reason": "no_match"},
        {"verdict": "error", "revision": None, "reason": "invalid_event"},
    ],
)
def test_inconsistent_receipts_fail_before_storage(changes):
    with pytest.raises(ValueError):
        event(**changes)


@pytest.mark.parametrize(
    "mode,response", [("enforce", "block"), ("delegate", "block"), ("observe", "continue")]
)
def test_review_has_no_matching_rule(mode, response):
    record = event(mode=mode, response=response, rule_id=None, verdict="review", reason="no_match")
    assert record.response == response


def test_structured_advice_is_separate_from_enforcement():
    record = event(
        verdict="review",
        rule_id=None,
        reason="no_match",
        advice={"status": "ok", "verdict": "allow", "risk": "low"},
    )
    assert record.response == "block"
    with pytest.raises(ValueError):
        event(
            verdict="review",
            rule_id=None,
            reason="no_match",
            response="continue",
            advice={"status": "ok", "verdict": "allow", "risk": "low"},
        )


@pytest.mark.parametrize(
    "source,kind",
    [("claude_read", "file.read"), ("claude_write", "file.write"), ("claude_mcp", "mcp.call")],
)
def test_adapter_kind_and_no_delegation(source, kind):
    assert event(source=source, kind=kind).kind == kind
    with pytest.raises(ValueError):
        event(source=source, kind="shell.exec")
    with pytest.raises(ValueError):
        event(source=source, kind=kind, mode="delegate", response="approve", verdict="allow")
    assert event(
        source=source,
        kind=kind,
        mode="delegate",
        response="block",
        verdict="error",
        reason="unsupported_mode",
        revision=None,
        rule_id=None,
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"mode": "observe", "response": "continue"},
        {"source": "kiro_replay"},
        {"denial_explanation": "arbitrary prose"},
        {"verdict": "allow", "response": "continue"},
        {"reason": "agent_scope", "rule_id": None},
    ],
)
def test_explanation_status_only_for_fixed_denials(changes):
    assert event(denial_explanation="no_text").denial_explanation == "no_text"
    with pytest.raises(ValueError):
        event(**({"denial_explanation": "available"} | changes))


def test_historical_allow_uses_a_possible_common_directory():
    from gjallarhorn.layers import intersect
    from gjallarhorn.policy import Bash, Mode, Rule, Verdict

    status = Bash("git status")
    home = Policy("both", (Rule("status", status, Verdict.ALLOW),), version=3)

    def peer(command, cwd, effect=Verdict.ALLOW):
        return Policy("peer", (Rule("r", Bash(command, cwd), effect),), version=3)

    scoped = peer(status.command, "/repo")
    team = intersect(home, [("B", 1, scoped)])
    claim = event(rule_id="status", verdict="allow", response="continue")
    assert team.evaluate(Bash("git status", "/repo"), Mode.ENFORCE).rule_id == "status"
    assert matches(claim, team, None)
    for conflict in (
        peer("git status", "/other"),
        peer("git status", None, Verdict.DENY),
        peer("git push", "/repo"),
    ):
        assert not matches(claim, intersect(home, [("B", 1, scoped), ("C", 1, conflict)]), None)


def test_historical_peer_review_of_one_step():
    from gjallarhorn.layers import intersect
    from gjallarhorn.policy import Bash, Mode, Rule, Verdict

    action = Bash("pwd && git status")
    home = Policy("both", (Rule("check", action, Verdict.ALLOW),), version=3)
    peer = Policy("peer", (Rule("ask", Bash("pwd"), Verdict.REVIEW),), version=3)
    team = intersect(home, [("B", 1, peer)])
    decision = team.evaluate(action, Mode.ENFORCE)
    assert decision.reason == "review_rule"
    assert matches(
        event(rule_id=decision.rule_id, verdict="review", reason="review_rule"), team, None
    )
    assert not matches(event(rule_id="check", verdict="allow", response="continue"), team, None)


def test_historical_length_limit_applies_before_rendering():
    from dataclasses import replace

    from gjallarhorn.policy import Bash, Mode, Rule, Verdict

    rule = Rule("check", Bash("pwd && git status"), Verdict.ALLOW)
    team = Policy("both", (rule,), version=3, max_command_chars=15)
    claim = event(rule_id="check", verdict="allow", response="continue")
    assert team.evaluate(Bash("pwd&&git status"), Mode.ENFORCE).rule_id == "check"
    assert matches(claim, team, None)
    assert not matches(claim, replace(team, max_command_chars=14), None)
    denied = Rule("freeze", Bash("git status"), Verdict.DENY)
    assert not matches(claim, replace(team, rules=(rule, denied)), None)


@pytest.mark.parametrize("mode", ["observe", "advise"])
def test_historical_review_uses_recorded_mode(mode):
    from gjallarhorn.policy import Bash, JudgeRequest, Mode, Rule, Verdict

    rule = Rule("ask", Bash("sudo -i"), Verdict.REVIEW)
    team = Policy("both", (rule,), version=3, judge=JudgeRequest("p", "analysis"))
    claim = {"rule_id": "ask", "verdict": "review", "reason": "review_rule"}
    assert team.evaluate(rule.action, Mode(mode)).rule_id == "ask"
    assert matches(event(**claim, mode=mode, response="continue"), team, None)
    assert not matches(event(**claim), team, None)
