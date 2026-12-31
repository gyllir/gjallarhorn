# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).parents[1] / "examples"


def compare(current, candidate, cases, mode="enforce", *extra):
    return subprocess.run(
        [
            Path(sys.executable).with_name("gjallarhorn"),
            "compare",
            "--current",
            current,
            "--candidate",
            candidate,
            "--cases",
            cases,
            "--mode",
            mode,
            *extra,
        ],
        capture_output=True,
        check=False,
        text=True,
    )


@pytest.mark.parametrize("mode,changes", [("observe", 0), ("enforce", 1), ("delegate", 1)])
def test_preview_changes(mode, changes):
    result = compare(
        EXAMPLES / "team-b.toml", EXAMPLES / "team-b-next.toml", EXAMPLES / "acceptance.toml", mode
    )
    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["summary"] == {
        "cases": 5,
        "verdict_changes": 2,
        "response_changes": changes,
        "new_allows": 1,
        "unexpected_allows": 0,
        "mismatches": 0,
    }
    assert report["results"][0]["before"] == "deny"
    assert report["results"][0]["after"] == "allow"
    assert "git status" not in result.stdout


def test_unexpected_allow_fails_without_executing_or_printing(tmp_path):
    marker = tmp_path / "touched"
    candidate = tmp_path / "policy.toml"
    candidate.write_text(
        f'revision="test"\n[[rules]]\nid="match"\ncommand="touch {marker}"\neffect="allow"'
    )
    cases = tmp_path / "cases.toml"
    cases.write_text(f'[[cases]]\nid="inert"\ncommand="touch {marker}"\nexpected="review"')
    result = compare(EXAMPLES / "team-a.toml", candidate, cases)
    assert result.returncode == 1
    assert json.loads(result.stdout)["summary"]["unexpected_allows"] == 1
    assert not marker.exists()
    assert str(marker) not in result.stdout + result.stderr


def test_reused_revision(tmp_path):
    bad = tmp_path / "bad.toml"
    bad.write_text((EXAMPLES / "team-b.toml").read_text().replace("deny", "allow"))
    assert compare(EXAMPLES / "team-b.toml", bad, EXAMPLES / "acceptance.toml").returncode == 2


@pytest.mark.parametrize(
    "text",
    [
        "cases=[]",
        "[[cases]]",
        "[[cases]]\nid='x'\ncommand='private'\nexpected='error'",
        (EXAMPLES / "acceptance.toml").read_text() * 2,
    ],
)
def test_bad_cases_fail_without_leaking(tmp_path, text):
    bad = tmp_path / "bad.toml"
    bad.write_text(text)
    result = compare(EXAMPLES / "team-a.toml", EXAMPLES / "team-b.toml", bad)
    assert result.returncode == 2
    assert "private" not in result.stdout + result.stderr


def test_delegation_cannot_override_baseline():
    result = compare(
        EXAMPLES / "team-b.toml",
        EXAMPLES / "team-b-next.toml",
        EXAMPLES / "acceptance.toml",
        "delegate",
        "--baseline",
        EXAMPLES / "organization.toml",
    )
    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert report["baseline"] == "org1"
    assert report["summary"]["new_allows"] == 0
    assert report["results"][0]["after_response"] == "block"
    assert report["results"][0]["after_reason"] == "organization_deny"


def test_unlabeled_allow_is_visible_and_can_gate_rollout(tmp_path):
    candidate = tmp_path / "next.toml"
    candidate.write_text(
        (EXAMPLES / "team-b-next.toml").read_text()
        + """
[[rules]]
id="extra"
command="private-action"
effect="allow"
"""
    )
    paths = (EXAMPLES / "team-b.toml", candidate, EXAMPLES / "acceptance.toml")
    preview = compare(*paths)
    assert preview.returncode == 0
    assert "private-action" not in preview.stdout + preview.stderr
    report = json.loads(preview.stdout)
    assert report["summary"]["mismatches"] == 0
    assert report["coverage"]["uncovered_new_allows"] == ["extra"]
    assert report["coverage"]["uncovered_changes"] == [
        {"before": "review", "before_rule": None, "after": "allow", "after_rule": "extra"}
    ]
    gated = compare(*paths, "enforce", "--require-allow-coverage")
    assert gated.returncode == 1
    assert json.loads(gated.stdout) == report


def test_precedence_and_removed_denials_are_visible_in_coverage(tmp_path):
    old = tmp_path / "old.toml"
    old.write_text("""revision="prior"
[[rules]]
id="retired"
command="private-action"
effect="deny"
""")
    candidate = tmp_path / "next.toml"
    candidate.write_text(
        (EXAMPLES / "team-b-next.toml").read_text()
        + """
[[rules]]
id="extra"
command="covered-by-baseline"
effect="allow"
[[rules]]
id="local-stop"
command="covered-by-local"
effect="deny"
[[rules]]
id="ineffective"
command="covered-by-local"
effect="allow"
"""
    )
    org = tmp_path / "org.toml"
    org.write_text("""revision="org"
[[rules]]
id="stop"
command="covered-by-baseline"
effect="deny"
""")
    result = compare(
        old,
        candidate,
        EXAMPLES / "acceptance.toml",
        "delegate",
        "--require-allow-coverage",
        "--baseline",
        org,
    )
    assert result.returncode == 0
    assert "covered-by-" not in result.stdout
    coverage = json.loads(result.stdout)["coverage"]
    assert coverage["uncovered_new_allows"] == []
    assert coverage["uncovered_changes"] == [
        {"before": "deny", "before_rule": "retired", "after": "review", "after_rule": None},
        {"before": "review", "before_rule": None, "after": "deny", "after_rule": "local-stop"},
    ]


def test_grouped_decisions_match_live_engine_across_rule_orders():
    from itertools import product

    from gjallarhorn.policy import Bash, Policy, Rule, Verdict
    from gjallarhorn.simulation import effective

    one, two, three = (Bash(s) for s in ("one", "two", "three"))
    options = list(product((one, two), (Verdict.ALLOW, Verdict.DENY)))
    baseline = Policy("org", (Rule("org-a", one, Verdict.DENY), Rule("org-b", three, Verdict.DENY)))
    for entries in product(options, repeat=4):
        rules = tuple(Rule(f"r{i}", *entry) for i, entry in enumerate(entries))
        for layer in (None, baseline):
            policy = Policy("team", rules, layer)
            actions = {r.action for r in rules}
            if layer:
                actions.update(r.action for r in layer.rules)
            assert effective(policy) == {a: policy.evaluate(a) for a in actions}


@pytest.mark.parametrize("mode,blocked", [("observe", 0), ("guard", 2)])
def test_interventions_separate_labels_from_responses(tmp_path, mode, blocked):
    cases = tmp_path / "cases.toml"
    cases.write_text("""cases=[
      {id="routine",command="git status -s",expected="allow"},
      {id="explicit",command="git status",expected="allow"},
      {id="missed",command="docker volume rm private-trial-volume",expected="deny"},
    ]""")
    result = compare(EXAMPLES / "guard-policy.toml", EXAMPLES / "guard-policy.toml", cases, mode)
    assert result.returncode == 1 and "private-trial-volume" not in result.stdout
    assert json.loads(result.stdout)["interventions"] == {
        "expected_allow": 2,
        "blocked_before": blocked,
        "blocked_after": blocked,
        "unmatched_after": ["routine"],
        "expected_deny": 1,
        "weaker_than_deny": ["missed"],
    }


@pytest.mark.parametrize(
    "outage, verdict",
    [("", "deny"), ('judge_outage="elevated"', "deny"), ('judge_outage="review"', "review")],
)
def test_preview_uses_effective_outage_mode(outage, verdict):
    from gjallarhorn.actions import Bash
    from gjallarhorn.policy import Mode, Policy
    from gjallarhorn.simulation import Case, simulate

    policy = Policy.parse(
        f'version=3\nrevision="r"\nrules=[{{id="ok",effect="allow",argv=["pwd"]}}]\n{outage}\n[judge]\nprofile="p"\nshare="analysis"\n'.encode()
    )
    cases = [Case("gray", Bash("make release"), "review")]
    report = simulate(policy, policy, cases, Mode.GUARD)
    assert report["results"][0]["after"] == verdict


def test_comparison_names_the_required_parser():
    from gjallarhorn.policy import Mode, Policy
    from gjallarhorn.simulation import simulate

    text = 'version=3\nrevision="{0}"\nshell_check="{0}"\nrules=[{{id="ok",effect="allow",argv=["pwd"]}}]'
    before, after = (
        Policy.parse(text.format(n).encode()) for n in ("tree-sitter-bash", "external")
    )
    settings = simulate(before, after, [], Mode.GUARD)["review_settings"]
    assert settings["before"]["shell_check"] == "tree-sitter-bash"
    assert settings["after"]["shell_check"] == "external"


def test_advise_preview_distinguishes_implicit_escalation():
    from dataclasses import replace

    from gjallarhorn.policy import Bash, JudgeRequest, Mode, Policy, Verdict
    from gjallarhorn.simulation import Case, simulate

    judge = JudgeRequest("p", "analysis")
    current = Policy("one", (), version=3, judge=judge)
    candidate = replace(current, revision="two", judge=replace(judge, escalate=True))
    cases = [Case("release", Bash("make release"), Verdict.DENY)]
    preview = simulate(current, candidate, cases, Mode.ADVISE)
    assert preview["judge"]["before"].get("escalate") is None
    assert preview["judge"]["after"]["escalate"] is True
    assert preview["summary"]["response_changes"] == 1


def test_unlabeled_coverage_uses_same_outage_as_cases():
    from dataclasses import replace

    from gjallarhorn.policy import Bash, JudgeRequest, Mode, Policy, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    action = Bash("make release")
    judge = JudgeRequest("p", "analysis")
    current = Policy(
        "one", (Rule("stop", action, Verdict.DENY),), version=3, judge=judge, judge_outage="block"
    )
    candidate = replace(current, revision="two", rules=())
    cases = [Case("release", action, Verdict.DENY)]
    assert simulate(current, candidate, cases, Mode.GUARD)["summary"]["verdict_changes"] == 0
    assert not simulate(current, candidate, [], Mode.GUARD)["coverage"]["uncovered_changes"]
    weaker = replace(candidate, judge_outage="review")
    assert (
        simulate(current, weaker, [], Mode.GUARD)["coverage"]["uncovered_changes"][0]["after"]
        == "review"
    )


def test_spacing_expansion_requires_the_canonical_allow_case():
    from gjallarhorn.policy import Bash, Mode, Policy, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    old = Policy("one", (Rule("old", Bash("git  status"), Verdict.ALLOW),))
    check = Rule("check", Bash("git status"), Verdict.ALLOW)
    push = Rule("push", Bash("git push"), Verdict.ALLOW)
    candidate = Policy("two", (check, push), version=3)
    cases = [Case("status", check.action, Verdict.ALLOW)]
    preview = simulate(old, candidate, cases, Mode.GUARD)
    assert preview["coverage"]["uncovered_new_allows"] == ["push"]
    cases = [Case("status", Bash("git  status"), Verdict.ALLOW)]
    assert (
        "check" in simulate(old, candidate, cases, Mode.GUARD)["coverage"]["uncovered_new_allows"]
    )


def _policy(revision, *rules, **options):
    from gjallarhorn.policy import Policy

    return Policy(revision, rules, version=3, **options)


def test_a_migration_shows_spacing_that_only_the_new_version_allows():
    from gjallarhorn.policy import Bash, Mode, Policy, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    old = Policy("a", (Rule("chain", Bash("pwd&&git status"), Verdict.ALLOW),))
    cases = [Case("short", Bash("pwd&&git status"), Verdict.ALLOW)]

    def missing(limit):
        new = _policy(
            "b", Rule("chain", Bash("pwd && git status"), Verdict.ALLOW), max_command_chars=limit
        )
        return simulate(old, new, cases, Mode.ENFORCE)["coverage"]["uncovered_new_allows"]

    assert missing(16) == ["chain"]
    # The old rule already allowed the only spelling that fits here.
    assert not missing(15)
    cases.append(Case("space", Bash("pwd&& git status"), Verdict.ALLOW))
    assert not missing(16)


def test_coverage_includes_the_compact_spelling_near_the_length_limit():
    from gjallarhorn.policy import Bash, Mode, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    who = Rule("who", Bash("whoami"), Verdict.ALLOW)
    chain = Rule("chain", Bash("pwd && git status"), Verdict.ALLOW)
    cases = [Case("who", who.action, Verdict.ALLOW)]

    def changes(before, after, limit):
        plans = [_policy("a", *before), _policy("b", *after)]
        plans = [replace(p, max_command_chars=limit) for p in plans]
        return simulate(*plans, cases, Mode.ENFORCE)["coverage"]["uncovered_changes"]

    from dataclasses import replace

    for limit in (15, 100):
        (row,) = changes((who, chain), (who,), limit)
        assert (row["before"], row["after"], row["before_rule"]) == ("allow", "review", "chain")
        (row,) = changes((who,), (who, chain), limit)
        assert (row["before"], row["after"], row["after_rule"]) == ("review", "allow", "chain")
    # A case for the written form is enough if the limit does not hide the rule.
    cases.append(Case("chain", chain.action, Verdict.REVIEW))
    assert not changes((who,), (who, chain), 100)
    assert len(changes((who,), (who, chain), 15)) == 1
    cases.append(Case("short", Bash("pwd&&git status"), Verdict.ALLOW))
    assert not changes((who,), (who, chain), 15)
    del cases[1:]
    # No spelling of the chain fits here.
    assert not changes((who, chain), (who,), 14)


def test_changed_limit_never_hides_a_lost_allow():
    from dataclasses import replace

    from gjallarhorn.policy import Bash, Mode, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    chain = Rule("chain", Bash("pwd && git status"), Verdict.ALLOW)
    before = _policy("a", chain, max_command_chars=15)
    after = replace(before, revision="b", max_command_chars=14)
    cases = [Case("chain", chain.action, Verdict.DENY)]
    (row,) = simulate(before, after, cases, Mode.ENFORCE)["coverage"]["uncovered_changes"]
    assert (row["before"], row["after"], row["before_rule"]) == ("allow", "deny", "chain")
    cases.append(Case("short", Bash("pwd&&git status"), Verdict.DENY))
    assert not simulate(before, after, cases, Mode.ENFORCE)["coverage"]["uncovered_changes"]


def test_preview_names_a_restricted_rule_with_another_action():
    from gjallarhorn.policy import Bash, Mode, Rule, Verdict
    from gjallarhorn.simulation import simulate

    def report(command, *, confirmation="block"):
        rule = Rule("restricted", Bash(command), Verdict.REVIEW, confirmation=confirmation)
        return simulate(old, _policy("b", rule), [], Mode.ENFORCE)

    old = _policy("a", Rule("restricted", Bash("git status"), Verdict.REVIEW, confirmation="block"))
    settings = report("git diff")["review_settings"]
    assert settings["before"]["changed_actions"] == []
    assert settings["after"]["changed_actions"] == ["restricted"]
    assert "git diff" not in str(settings)
    assert "review_settings" not in report("git status")


def test_changed_limit_never_hides_a_new_allow():
    from gjallarhorn.policy import Bash, Mode, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    who = Rule("who", Bash("whoami"), Verdict.ALLOW)
    chain = Rule("chain", Bash("pwd && git status"), Verdict.ALLOW)
    before = _policy("a", who)
    after = _policy("b", who, chain, max_command_chars=15)
    cases = [Case("who", who.action, Verdict.ALLOW)]
    for case in (None, Case("chain", chain.action, Verdict.DENY)):
        coverage = simulate(before, after, cases + [case] * bool(case), Mode.ENFORCE)["coverage"]
        assert coverage["uncovered_new_allows"] == ["chain"]
        assert len(coverage["uncovered_changes"]) == 1
    cases.append(Case("short", Bash("pwd&&git status"), Verdict.ALLOW))
    coverage = simulate(before, after, cases, Mode.ENFORCE)["coverage"]
    assert not coverage["uncovered_new_allows"]
    # The command in the written form is now blocked instead of reviewed. That is still shown.
    assert [row["after"] for row in coverage["uncovered_changes"]] == ["deny"]


def test_spacing_separates_rules_of_version_one():
    from gjallarhorn.policy import Bash, Mode, Policy, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    def policy(revision, effect):
        wide = Rule("wide", Bash("git  status"), effect)
        return Policy(revision, (Rule("plain", Bash("git status"), Verdict.ALLOW), wide))

    plans = policy("a", Verdict.DENY), policy("b", Verdict.ALLOW)
    cases = [Case("plain", Bash("git status"), Verdict.ALLOW)]
    coverage = simulate(*plans, cases, Mode.ENFORCE)["coverage"]
    assert coverage["uncovered_new_allows"] == ["wide"]
    cases.append(Case("wide", Bash("git  status"), Verdict.ALLOW))
    assert not simulate(*plans, cases, Mode.ENFORCE)["coverage"]["uncovered_changes"]


@pytest.mark.parametrize("labeled", ["pwd && whoami", "pwd&&whoami"])
def test_spacing_separates_rules_of_a_version_one_candidate(labeled):
    from gjallarhorn.policy import Bash, Mode, Policy, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    texts = {"pwd && whoami": "wide", "pwd&&whoami": "short"}
    current = _policy("a", Rule("ask", Bash("pwd && whoami"), Verdict.REVIEW))
    rules = tuple(Rule(name, Bash(text), Verdict.ALLOW) for text, name in texts.items())
    cases = [Case("one", Bash(labeled), Verdict.ALLOW)]
    coverage = simulate(current, Policy("b", rules), cases, Mode.ENFORCE)["coverage"]
    del texts[labeled]
    assert coverage["uncovered_new_allows"] == list(texts.values())


@pytest.mark.parametrize("wide_first", [False, True])
def test_a_case_stands_only_for_the_rule_that_decided_it(wide_first):
    from gjallarhorn.actions import McpCall
    from gjallarhorn.patterns import parse_pattern
    from gjallarhorn.policy import Bash, Mode, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    tool, server = (
        Rule(name, parse_pattern({"kind": "mcp.call", "server": "mail", **extra}), Verdict.DENY)
        for name, extra in (("tool", {"tool": "send"}), ("server", {}))
    )
    who = Rule("who", Bash("whoami"), Verdict.ALLOW)
    rules = (server, tool) if wide_first else (tool, server)
    cases = [Case("send", McpCall("mail", "send", '{"to":"x"}'), Verdict.REVIEW)]
    report = simulate(_policy("a", who, *rules), _policy("b", who), cases, Mode.ENFORCE)
    # The first matching rule decides the case. It says nothing about the other tools.
    assert [row["before_rule"] for row in report["coverage"]["uncovered_changes"]] == (
        [] if wide_first else ["server"]
    )


def test_a_case_in_one_folder_does_not_cover_an_allow_everywhere():
    from gjallarhorn.policy import Bash, Mode, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    who = Rule("who", Bash("whoami"), Verdict.ALLOW)
    status = Rule("status", Bash("git status"), Verdict.ALLOW)
    policies = _policy("a", who), _policy("b", who, status)
    for cwd, missing in (("/workspace", ["status"]), (None, [])):
        cases = [Case("status", Bash("git status", cwd), Verdict.ALLOW)]
        report = simulate(*policies, cases, Mode.ENFORCE)
        assert report["coverage"]["uncovered_new_allows"] == missing


def test_coverage_includes_every_kind_of_file_change():
    from gjallarhorn.patterns import FileChange
    from gjallarhorn.policy import Bash, Mode, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    who = Rule("who", Bash("whoami"), Verdict.ALLOW)
    folder = Rule("folder", FileChange("/work/migrations"), Verdict.DENY)
    cases = [Case("who", who.action, Verdict.ALLOW)]
    classes = {"class_rules": (("file.write", Verdict.DENY),)}
    before, after = _policy("a", who, **classes), _policy("b", who, folder, **classes)
    (row,) = simulate(before, after, cases, Mode.ENFORCE)["coverage"]["uncovered_changes"]
    assert (row["before"], row["after"], row["after_rule"]) == ("review", "deny", "folder")
    # Each of the other kinds can be the only one that changes.
    for kind in ("file.edit", "file.patch"):
        others = tuple(
            (name, Verdict.DENY)
            for name in ("file.write", "file.edit", "file.patch")
            if name != kind
        )
        before = _policy("a", who, class_rules=others)
        after = _policy("b", who, folder, class_rules=others)
        (row,) = simulate(before, after, cases, Mode.ENFORCE)["coverage"]["uncovered_changes"]
        assert (row["before"], row["after"], row["after_rule"]) == ("review", "deny", "folder")
    # The rule is reported once, also where it changes every kind.
    plain = _policy("a", who), _policy("b", who, folder)
    assert len(simulate(*plain, cases, Mode.ENFORCE)["coverage"]["uncovered_changes"]) == 1


def test_current_policy_that_refuses_the_mode_blocks_in_the_preview():
    from gjallarhorn.policy import Bash, MinimumError, Mode, Rule, Verdict
    from gjallarhorn.simulation import Case, simulate

    pwd = Rule("pwd", Bash("pwd"), Verdict.ALLOW)
    push = Rule("push", Bash("git push"), Verdict.REVIEW, confirmation="fido2")
    strict, plain = _policy("a", pwd, push), _policy("b", pwd)
    cases = [Case("pwd", pwd.action, Verdict.ALLOW)]
    preview = simulate(strict, plain, cases, Mode.OBSERVE)
    (row,) = preview["results"]
    assert (row["before"], row["before_response"]) == ("error", "block")
    assert (row["after"], row["after_response"]) == ("allow", "continue")
    assert preview["summary"]["response_changes"] == 1
    assert simulate(strict, plain, cases, Mode.ENFORCE)["summary"]["response_changes"] == 0
    with pytest.raises(MinimumError):
        simulate(plain, strict, cases, Mode.OBSERVE)
