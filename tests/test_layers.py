# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
from dataclasses import replace
from itertools import permutations

import pytest

from gjallarhorn.actions import Bash
from gjallarhorn.layers import intersect
from gjallarhorn.policy import Policy, Rule, Verdict


def test_order_independent_memberships():
    cmd = Bash("whoami")

    def layer(effect):
        return Policy(effect, (Rule("same", cmd, effect),), version=3)

    a, b, c = map(layer, (Verdict.ALLOW, Verdict.REVIEW, Verdict.DENY))
    for primary, other, last in permutations((a, b, c)):
        combined = intersect(primary, [("X", 1, other), ("Y", 2, last)])
        assert combined.evaluate(cmd).verdict == Verdict.DENY
        assert replace(combined, baseline=c).evaluate(cmd).reason == "organization_deny"
    assert intersect(a, [("T", 2, a)]).evaluate(cmd).verdict == Verdict.ALLOW
    unknown = replace(b, rules=())
    assert intersect(a, [("T", 2, unknown)]).evaluate(cmd).verdict == Verdict.REVIEW
    strict = replace(b, receipt_mode="all", confirmation=(("deny", "block"),), max_command_chars=4)
    joined = intersect(a, [("T", 3, strict)])
    assert joined.evaluate(cmd).reason == "split_required"
    assert joined.needs_receipt("review", False)
    with pytest.raises(ValueError):
        joined.verification("deny", "reviewer")
    with pytest.raises(ValueError):
        intersect(a, [("X", 3, replace(b, version=2))])


def test_another_team_denial_keeps_the_review_factor():
    from gjallarhorn.policy import MissingReviewFactor

    cmd = Bash("whoami")
    denies = Policy("a", (Rule("stop", cmd, Verdict.DENY),), version=3)
    needs_key = Policy("b", (), version=3, confirmation=(("review", "fido2"),))
    for first, second in ((denies, needs_key), (needs_key, denies)):
        joined = intersect(first, [("T", 1, second)])
        assert joined.evaluate(cmd).verdict == Verdict.DENY
        with pytest.raises(MissingReviewFactor):
            joined.verification("deny", "reviewer", "matched", action=cmd)
    assert not denies.verification("deny", "reviewer", "matched", action=cmd)


def test_per_rule_requirements_cannot_be_masked_by_another_match():
    from gjallarhorn.policy import Mode

    policy = Policy.parse(b"""version=3
revision="requirements"
rules=[
 {id="one",effect="deny",argv=["whoami"]},
 {id="two",effect="review",argv=["pwd"],confirmation="block"},
 {id="three",effect="review",argv=["hostname"],confirmation="fido2"}
]""")
    policy = replace(policy, baseline=Policy("org", (), factors=(("reviewer", "pin"),)))
    assert not policy.verification("deny", "reviewer", "matched", rule_id="one")
    for command in ("whoami ; pwd", "pwd ; whoami"):
        with pytest.raises(ValueError, match="No exception"):
            policy.verification("deny", "reviewer", "matched", rule_id="one", action=Bash(command))
    assert (
        policy.verification(
            "deny", "reviewer", "matched", rule_id="one", action=Bash("whoami ; hostname")
        )
        == "pin"
    )
    with pytest.raises(ValueError):
        policy.verification("review", "reviewer", "review_rule", rule_id="two")
    with pytest.raises(ValueError):
        policy.check_mode(Mode.ADVISE)


def test_review_changes_are_visible_even_when_verdict_stays_denied():
    from gjallarhorn.policy import Mode
    from gjallarhorn.simulation import simulate

    old = Policy("old", (Rule("r", Bash("pwd"), Verdict.DENY, confirmation="block"),), version=3)
    new = replace(old, revision="new", rules=(replace(old.rules[0], confirmation=None),))
    report = simulate(old, new, [], Mode.ENFORCE)
    assert report["review_settings"]["before"]["rules"] == {"r": "block"}
    assert report["review_settings"]["after"]["rules"] == {}


def test_enterprise_baseline():
    from pathlib import Path

    from gjallarhorn.policy import MinimumError, Mode

    pytest.importorskip("cryptography")
    examples = Path(__file__).resolve().parents[1] / "examples"
    baseline = Policy.parse((examples / "enterprise-baseline.toml").read_bytes(), deny_only=True)
    policy = replace(Policy.parse((examples / "guard-policy.toml").read_bytes()), baseline=baseline)
    policy.check_mode(Mode.GUARD)
    with pytest.raises(MinimumError):
        policy.check_mode(Mode.OBSERVE)
    assert baseline.personal_review and baseline.reviewer_keys == ()
    assert dict(baseline.confirmation) == {"review": "standard", "deny": "fido2"}
    assert policy.needs_receipt("deny", False)
    assert policy.needs_receipt("review", True)
    assert not policy.needs_receipt("review", False)
    assert policy.exception_mode("unclassified") == "block"
    assert policy.evaluate(Bash("pwd" + " " * 254)).reason == "split_required"
