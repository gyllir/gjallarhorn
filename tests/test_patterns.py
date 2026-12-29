# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Rules for a path or an MCP tool."""

import json
import sys
import unicodedata
from dataclasses import replace

import pytest

from gjallarhorn.actions import Bash, FileEdit, FilePatch, FileRead, FileWrite, McpCall
from gjallarhorn.hook import assess
from gjallarhorn.layers import intersect
from gjallarhorn.policy import Mode, Policy, Verdict
from gjallarhorn.simulation import Case, simulate

DIGEST = "a" * 64


def rule(action, effect="deny", name="stop", extra=""):
    return f'[[rules]]\nid = "{name}"\neffect = "{effect}"\naction = {action}\n{extra}'


def path(value, *args, **kwargs):
    return rule(f'{{ kind = "file.change", path = {json.dumps(value)} }}', *args, **kwargs)


def policy(*rules, version=3, revision="p1", deny_only=False):
    text = f'version = {version}\nrevision = "{revision}"\n' + "".join(rules)
    return Policy.parse(text.encode(), deny_only=deny_only)


def verdict(rules, target):
    return rules.evaluate(FileWrite(target, DIGEST)).verdict


@pytest.mark.parametrize("effect,reason", [("deny", "matched"), ("review", "review_rule")])
def test_a_path_rule_covers_every_kind_of_change(effect, reason):
    rules = policy(path("/work/app/migrations", effect))
    target = "/work/app/migrations/1.sql"
    for action in (
        FileWrite(target, DIGEST),
        FileEdit(target, DIGEST),
        FilePatch(("/work/app/README.md", target), DIGEST),
        FileWrite("/work/app/migrations", DIGEST),
    ):
        found = rules.evaluate(action)
        assert (found.verdict, found.reason, found.rule_id) == (effect, reason, "stop")
    for action in (
        FileWrite("/work/app/migrations-old/1.sql", DIGEST),
        FileWrite("/other/work/app/migrations/1.sql", DIGEST),
        FilePatch(("/work/app/README.md",), DIGEST),
        FileRead(target),
        Bash("touch " + target),
    ):
        assert rules.evaluate(action).reason == "no_match"


@pytest.mark.parametrize("value", [".github/workflows", ".github/workflows/"])
def test_a_relative_path_matches_in_every_folder(value):
    rules = policy(path(value))
    for target in (
        "/home/me/app/.github/workflows/ci.yml",
        "/.github/workflows",
        "c:/work/.github/workflows/ci.yml",
    ):
        assert verdict(rules, target) == "deny"
    for target in ("/app/github/workflows/x", "/app/x.github/workflows/x", "/app/.github/x"):
        assert verdict(rules, target) == "review"


@pytest.mark.parametrize(
    "value,target",
    [
        ("/work/app", "/work/x/../app/file"),
        ("/work/app", "//work//app/file"),
        ("/work/app", "/work/./app/file"),
        ("/work/app", "/Work/APP/file"),
        ("/Work/App", "/work/app/file"),
        ("/var/app", "/private/var/app/file"),
        ("/private/var/app", "/var/app/file"),
        ("/private/var/app", "/Private/Var/App/file"),
        ("private/keys", "/private/keys/file"),
        ("/work/Grüße", "/work/" + unicodedata.normalize("NFD", "grüße") + "/file"),
        ("C:\\Work\\App\\", "c:/work/app/file"),
        ("c:/work/app", "/c/Work/app/file"),
        ("C:\\", "c:/file"),
        ("/", "/any/file"),
    ],
)
def test_other_spellings_of_a_path_match(value, target):
    assert verdict(policy(path(value)), target) == "deny"


def test_a_short_rule_does_not_grow():
    assert verdict(policy(path("/work/report")), "/work/report*") == "review"
    assert verdict(policy(path("/private")), "/work/file") == "review"
    assert verdict(policy(path("/privatedata")), "/data/file") == "review"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "//",
        "/work/*",
        "*.pem",
        "file?",
        "~/app",
        "$HOME/app",
        "../app",
        "/work/../app",
        "./app",
        "/work//app",
        "app//",
        "app\\src",
        "\\\\server\\share",
        "C:/SECRET~1",
        "line\nbreak",
    ],
)
def test_a_path_that_could_never_match_is_refused(value):
    with pytest.raises(ValueError, match="Invalid rule path"):
        policy(path(value))


@pytest.mark.parametrize(
    "action",
    [
        '{ kind = "file.change" }',
        '{ kind = "file.change", path = 1 }',
        '{ kind = "file.change", path = "a", sha256 = "' + DIGEST + '" }',
        '{ kind = "file.write", path = "/a" }',
        '{ kind = "mcp.call" }',
        '{ kind = "mcp.call", tool = "list" }',
        '{ kind = "mcp.call", server = "*" }',
        '{ kind = "mcp.call", server = "a", tool = "" }',
        '{ kind = "mcp.call", server = "a", arguments = {} }',
    ],
)
def test_incomplete_actions_are_refused(action):
    with pytest.raises(ValueError):
        policy(rule(action))


SERVER = '{ kind = "mcp.call", server = "github" }'
TOOL = '{ kind = "mcp.call", server = "github", tool = "delete_repo" }'


@pytest.mark.parametrize("action", [SERVER, TOOL, '{ kind = "file.change", path = "a" }'])
def test_broad_rules_only_restrict(action):
    with pytest.raises(ValueError, match="Broad rules may restrict only"):
        policy(rule(action, "allow"))
    with pytest.raises(ValueError):
        policy(rule(action), version=2)
    with pytest.raises(ValueError):
        policy(rule(action, "review"), deny_only=True)


@pytest.mark.parametrize("effect", ["deny", "review"])
def test_an_mcp_rule_ignores_the_arguments(effect):
    one, every = policy(rule(TOOL, effect)), policy(rule(SERVER, effect))
    for arguments in ("{}", '{"name":"app"}'):
        call = McpCall("github", "delete_repo", arguments)
        for rules in (one, every):
            assert (rules.evaluate(call).verdict, rules.evaluate(call).rule_id) == (effect, "stop")
    other = McpCall("github", "list", "{}")
    assert one.evaluate(other).reason == "no_match"
    assert every.evaluate(other).rule_id == "stop"
    for rules in (one, every):
        assert rules.evaluate(McpCall("gitlab", "delete_repo", "{}")).reason == "no_match"


def test_the_stricter_rule_wins():
    exact = f'{{ kind = "file.write", path = "/work/a", sha256 = "{DIGEST}" }}'
    allow = rule(exact, "allow", "exact")
    assert verdict(policy(allow), "/work/a") == "allow"
    assert verdict(policy(allow, path("/work", "review")), "/work/a") == "review"
    both = path("/work", "review", "ask"), path("a", "deny", "never")
    for rules in (both, both[::-1]):
        assert policy(*rules).evaluate(FileWrite("/work/a", DIGEST)).rule_id == "never"


def test_every_layer_applies_a_path_and_a_tool():
    team = policy(rule('{ kind = "file.read", path = "/a" }', "allow", "read"))
    call = McpCall("github", "delete_repo", "{}")
    change = FileEdit("/work/a", DIGEST)
    deny = policy(path("/work"), rule(TOOL, name="tool"), revision="p2", deny_only=True)
    for action, name in ((change, "stop"), (call, "tool")):
        organization = replace(team, baseline=deny).evaluate(action)
        assert (organization.reason, organization.rule_id) == ("organization_deny", name)
        personal = replace(team, personal=deny).evaluate(action)
        assert (personal.reason, personal.rule_id) == ("personal_deny", name)
        joined = intersect(team, [("other", 1, deny)]).evaluate(action)
        assert joined.verdict is Verdict.DENY and joined.rule_id.startswith("peer-")


def test_requirements_of_every_covering_rule_apply():
    rules = policy(
        path("/work", "review", "ask"), path("/work/a", "review", "block", 'confirmation="block"')
    )
    assert not rules.verification(
        "review", "me", "review_rule", rule_id="ask", action=FileEdit("/work/b", DIGEST)
    )
    with pytest.raises(ValueError, match="No exception"):
        rules.verification(
            "review", "me", "review_rule", rule_id="ask", action=FileEdit("/work/a", DIGEST)
        )


@pytest.mark.parametrize("text", [path("migrations"), path("/work"), rule(TOOL), rule(SERVER)])
def test_a_preview_shows_a_removed_restriction(text):
    before = policy(text)
    after = Policy.parse(b'version=3\nrevision="p2"\nrules=[]\n[classes]\n"file.ssh"="deny"')
    report = simulate(before, after, [], Mode.GUARD)
    (change,) = report["coverage"]["uncovered_changes"]
    assert (change["before"], change["after"], change["before_rule"]) == ("deny", "review", "stop")
    assert "migrations" not in json.dumps(report)
    covered = [
        Case("file", FileEdit("/work/migrations/1", DIGEST), Verdict.REVIEW),
        Case("tool", McpCall("github", "delete_repo", "{}"), Verdict.REVIEW),
    ]
    report = simulate(before, after, covered, Mode.GUARD)
    assert not report["coverage"]["uncovered_changes"] and report["summary"]["verdict_changes"] == 1


EMPTY = '{ kind = "mcp.call", server = "github", tool = "delete_repo", arguments = {} }'


@pytest.mark.parametrize(
    ("narrow", "wide", "case"),
    [
        (path("/work/docs"), path("/work"), FileEdit("/work/docs/file", DIGEST)),
        (rule(EMPTY), rule(TOOL), McpCall("github", "delete_repo", "{}")),
        (rule(TOOL), rule(SERVER), McpCall("github", "delete_repo", "{}")),
    ],
)
def test_a_preview_shows_a_wider_restriction(narrow, wide, case):
    # The only case is denied before and after, so it does not stand for the rest.
    cases = [Case("known", case, Verdict.DENY)]
    report = simulate(policy(narrow), policy(wide, revision="p2"), cases, Mode.GUARD)
    (change,) = report["coverage"]["uncovered_changes"]
    assert (change["before"], change["after"]) == ("review", "deny")


def test_a_hook_applies_and_explains_the_rule(tmp_path, monkeypatch, capsys):
    from gjallarhorn import cli
    from gjallarhorn.hook import format_reason

    device = tmp_path / "device.toml"
    device.write_text('mode="guard"\npolicy="policy.toml"\naudit="events"\n')
    text = 'version = 3\nrevision = "p1"\n' + path(
        "migrations", extra='description = "Written by the release job."\n'
    )
    (tmp_path / "policy.toml").write_text(text)
    patch = "*** Begin Patch\n*** Update File: src/a\n*** Move to: migrations/1.sql\n*** End Patch"
    raw = json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "apply_patch",
            "tool_input": {"command": patch},
            "cwd": "/work",
        }
    ).encode()
    result = assess(device, raw, source="codex")
    assert (result["kind"], result["rule_id"]) == ("file.patch", "stop")
    assert result["response"] == "block" and "release job" in format_reason(result)
    assert "1.sql" not in (tmp_path / "events").read_text()

    monkeypatch.setattr(sys, "argv", ["gjallarhorn", "validate", "--config", str(device)])
    assert cli.main() == 0 and "1 rules" in capsys.readouterr().out
    for old, new, hint in (
        ('"migrations"', '"*.sql"', "rule_path"),
        ('"deny"', '"allow"', "broad_allow"),
    ):
        (tmp_path / "policy.toml").write_text(text.replace(old, new))
        assert cli.main() == 1 and hint in capsys.readouterr().err


def test_the_example_matches_its_cases():
    from pathlib import Path

    from gjallarhorn.simulation import load_cases

    examples = Path(__file__).parents[1] / "examples"
    rules = Policy.parse((examples / "restrictions.toml").read_bytes())
    for case in load_cases(examples / "restrictions-cases.toml", typed=True):
        found = rules.evaluate(case.action)
        assert found.verdict == case.expected and found.rule_id, case.id
