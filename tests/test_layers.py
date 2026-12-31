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


def test_published_escalation_settings_stay_combinable():
    text = 'version=3\nrevision="{}"\njudge={{profile="p",share="analysis"{}}}\nrules=[{{id="r",effect="deny",argv=["pwd"]}}]\n'
    number, off, unset = (
        Policy.parse(text.format(name, setting).encode())
        for name, setting in (("a", ",escalate=0.0"), ("b", ",escalate=false"), ("c", ""))
    )
    # Earlier releases compared the values, but only `false` turned the escalation off.
    assert intersect(number, [("T", 1, off)]).may_escalate
    assert not intersect(off, [("T", 1, number)]).may_escalate
    for first, second in ((number, unset), (off, unset)):
        with pytest.raises(ValueError):
            intersect(first, [("T", 1, second)])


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


@pytest.mark.parametrize("command", ["nice", "env"])
def test_standalone_wrapper(command):
    cmd = Bash(command)
    policy = Policy("a", (Rule("read", cmd, Verdict.ALLOW),), version=3)
    assert policy.evaluate(cmd).verdict == Verdict.ALLOW
    for partial in ("nice -n", "env -u", "timeout 1", "command -v git"):
        assert policy.evaluate(Bash(partial)).reason == "unclassified"


@pytest.mark.parametrize(
    "command,first,second",
    [
        ("git push", "git push", "git push"),
        ("pwd && /usr/bin/git status", "pwd && git status", "pwd"),
        ("/usr/bin/git status && pwd", "git status && pwd", "pwd"),
        ("/usr/bin/git status", "git status", "/usr/bin/git status"),
    ],
)
def test_denial_precedence(command, first, second):
    a = Rule("first", Bash(first), Verdict.DENY)
    b = Rule("second", Bash(second), Verdict.DENY)
    assert Policy("a", (a, b), version=3).evaluate(Bash(command)).rule_id == "first"


def test_denial_ignores_only_comment_text():
    rule = Rule("stop", Bash("git push"), Verdict.DENY)
    policy = Policy("a", (), version=3, baseline=Policy("org", (rule,), version=3))
    assert policy.evaluate(Bash("pwd # next steps: build && git push")).reason == "unclassified"
    assert policy.evaluate(Bash("echo ok\npwd # build && git push")).reason == "unclassified"
    for text in (
        "pwd '#' && git push",
        "pwd # next\ngit push",
        "echo a#b && git push",
        r"echo a\ # && git push",
    ):
        assert policy.evaluate(Bash(text)).reason == "organization_deny"


def test_denial_ignores_text_that_only_goes_into_a_file():
    rule = Rule("stop", Bash("git clean -fd"), Verdict.DENY)
    policy = Policy("a", (rule,), version=3)
    text = "<<'END'\ngit clean -fd\nEND"
    assert policy.evaluate(Bash(f"cat > examples.txt {text}")).reason == "unclassified"
    assert policy.evaluate(Bash(f"cat >| examples.txt {text}")).reason == "unclassified"
    for command in (
        f"bash {text}",
        f"cat > a.sh {text}\nsh a.sh",
        f"cat >| a.sh {text}\nsh a.sh",
        f"cat > a.txt {text}\ngit clean -fd",
        "cat > a.txt <<END\n$(\ngit clean -fd\n)\nEND",
    ):
        assert policy.evaluate(Bash(command)).rule_id == "stop"


def test_last_identical_allow():
    earlier = Rule("first", Bash("pwd"), Verdict.ALLOW)
    policy = Policy("a", (earlier, replace(earlier, id="last")), version=3)
    assert policy.evaluate(Bash("pwd")).rule_id == "last"
