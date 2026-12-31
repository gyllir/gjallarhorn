# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from gjallarhorn.actions import Bash, parse_action
from gjallarhorn.hook import assess
from gjallarhorn.policy import Mode, Policy, Verdict
from gjallarhorn.simulation import load_cases, simulate

EXAMPLES = Path(__file__).parents[1] / "examples"
RAW = (EXAMPLES / "actions.toml").read_bytes()
TEAM = Policy.parse(RAW)


def config(root):
    path = root / "config.toml"
    path.write_bytes((EXAMPLES / "actions-local.toml").read_bytes())
    (root / "actions.toml").write_bytes(RAW)
    return path


def test_patch_can_move_many_files():
    from gjallarhorn import hosts

    def patch(count, last="/w/new"):
        body = "".join(
            f"*** Update File: /w/a{i}\n*** Move to: {last if i == count - 1 else '/w/b'}{i}\n"
            for i in range(count)
        )
        event = {
            "hook_event_name": "PreToolUse",
            "tool_name": "apply_patch",
            "tool_input": {"command": f"*** Begin Patch\n{body}*** End Patch\n"},
        }
        return hosts.decode("codex", json.dumps(event).encode())

    assert patch(33).paths[-1] == "/w/new32"
    with pytest.raises(ValueError):
        patch(513)


def test_typed_simulation_matches_engine_and_requires_new_allows():
    cases = load_cases(EXAMPLES / "action-cases.toml", typed=True)
    current = Policy("empty", ())
    report = simulate(current, TEAM, cases, Mode.ENFORCE)
    assert report["summary"]["mismatches"] == 0
    assert report["summary"]["new_allows"] == 6
    assert not report["coverage"]["uncovered_new_allows"]
    assert "workspace" not in json.dumps(report)
    missing = simulate(current, TEAM, cases[1:], Mode.ENFORCE)
    assert missing["coverage"]["uncovered_new_allows"] == ["status"]
    with pytest.raises(ValueError):
        load_cases(EXAMPLES / "action-cases.toml")


@pytest.mark.parametrize(
    "command",
    [
        "git status",
        "git status --short --branch",
        "pwd || git status",
        "pwd && git status && pwd",
        "pwd; git status",
        "pwd | git status",
        "pwd",
    ],
)
def test_no_implicit_compound_or_partial_approval(command):
    assert TEAM.evaluate(Bash(command, "/workspace")).verdict == Verdict.REVIEW


@pytest.mark.parametrize(
    "command",
    [
        "git 'status' --short",
        "git status --short # note",
        "git status --short\n",
        "git status --short >file",
        "git $sub --short",
        "pwd &&",
        "pwd && git status &",
        "git status --short *",
        "pwd && git status\npwd",
    ],
)
def test_incomplete_analysis_needs_review(command):
    result = TEAM.evaluate(Bash(command, "/workspace"))
    assert result.verdict is Verdict.REVIEW
    assert result.reason == "unclassified"


def test_input_beyond_every_check_is_denied():
    result = TEAM.evaluate(Bash("pwd && git status" + " " * 4096, "/workspace"))
    assert (result.verdict, result.reason) == (Verdict.DENY, "unclassified")


def test_spacing_cwd_and_legacy_behavior():
    legacy = Policy.parse((EXAMPLES / "team-a.toml").read_bytes())
    assert legacy.evaluate(Bash("git  status", "/workspace")).verdict == Verdict.REVIEW
    assert legacy.evaluate(Bash("git status", "/workspace")).verdict == Verdict.ALLOW
    assert TEAM.evaluate(Bash(" git\tstatus  --short ", "/workspace")).rule_id == "status"
    assert TEAM.evaluate(Bash("git status --short", "/workspace/sub")).verdict == Verdict.REVIEW
    assert TEAM.evaluate(Bash("pwd&&git status")).rule_id == "inspect"
    assert TEAM.evaluate(Bash("pwd || git clean -fd | pwd")).rule_id == "stop"


def test_layered_denials_and_migration():
    legacy = Policy.parse(b'revision="old"\nrules=[{id="x",command="git  status",effect="deny"}]')
    assert (
        replace(TEAM, baseline=legacy).evaluate(Bash("pwd&&git status")).reason
        == "organization_deny"
    )
    org = Policy.parse(b'version=2\nrevision="org"\nrules=[{id="a",argv=["pwd"],effect="deny"}]')
    old = Policy.parse(
        b'revision="one"\nrules=[{id="yes",command="pwd && git status",effect="allow"}]'
    )
    assert replace(old, baseline=org).evaluate(Bash("pwd && git status")).rule_id == "a"
    assert "inspect" in simulate(old, TEAM, [], Mode.ENFORCE)["coverage"]["uncovered_new_allows"]
    veto = Policy.parse(
        RAW.replace(b'id = "inspect"\neffect = "allow"', b'id = "inspect"\neffect = "deny"')
    )
    assert veto.evaluate(Bash("date; pwd && git status | cat")).rule_id == "inspect"


@pytest.mark.parametrize(
    "fields",
    [
        'argv=["git status"]',
        'command="pwd"',
        'argv=["$p"]',
        'argv=["a=b","pwd"]',
        'argv=["if"]',
        "argv=[]",
        'argv=["pwd"]\ncwd="../bad"',
        'argv=["pwd"]\nextra=true',
        'steps=[["pwd"], ["date"]]\noperators=["&"]',
        'steps=[["pwd"]]\noperators=[]',
        'action={kind="shell.exec",command="pwd"}',
        'argv=["bad word "]',
    ],
)
def test_invalid_rule(fields):
    with pytest.raises(ValueError):
        Policy.parse(
            ('version=2\nrevision="v"\n[[rules]]\nid="r"\neffect="allow"\n' + fields).encode()
        )


def test_scoped_denials_rejected():
    with pytest.raises(ValueError):
        Policy.parse(RAW.replace(b"allow", b"deny"))


@pytest.mark.parametrize(
    "action",
    [
        {"kind": "file.write", "path": "/workspace/new.txt", "sha256": "a" * 64},
        {"kind": "file.read", "path": "/workspace/new.txt"},
        {"kind": "http.request", "method": "HEAD", "url": "https://docs.example.org/index"},
        {
            "kind": "mcp.call",
            "server": "inventory",
            "tool": "list",
            "arguments": {"limit": 3, "archived": 0},
        },
    ],
)
def test_no_cross_action_or_value_coercion(action):
    assert TEAM.evaluate(parse_action(action)).verdict is Verdict.REVIEW


@pytest.mark.parametrize(
    "raw",
    [
        b'{"kind":"shell.exec","command":"pwd","command":"pwd && git status"}',
        b'{"kind":"file.read","path":"/a/../b"}',
        b'{"kind":"file.read","path":"//a/b"}',
        b'{"kind":"file.write","path":"/tmp/test"}',
        b'{"kind":"shell.exec","command":"pwd","cwd":null}',
        b'{"kind":"file.read","path":"/workspace/README.md","mode":"delegate"}',
        b'{"kind":"http.request","method":"GET","url":"https://user@docs.example.org/index"}',
        b'{"kind":"mcp.call","server":"inventory","tool":"list","arguments":{"limit":3.0}}',
        b'{"kind":"another.tool"}',
        b"null",
        b" " * 1048577,
    ],
)
def test_bad_event_never_approved(tmp_path, raw):
    result = assess(config(tmp_path), raw, source="action_json")
    assert result["kind"] == "unknown"
    assert result["response"] == "block" and result["reason"] == "invalid_event"


def test_stdin_contract_and_redaction(tmp_path):
    args = [Path(sys.executable).with_name("gjallarhorn"), "check", "--config", config(tmp_path)]
    for path, code in [("README.md", 0), ("other", 2)]:
        result = subprocess.run(
            args,
            capture_output=True,
            check=False,
            input=json.dumps({"kind": "file.read", "path": "/workspace/" + path}).encode(),
        )
        assert result.returncode == code
        assert json.loads(result.stdout)["response"] == ("block" if code else "continue")
        assert b"workspace" not in result.stdout + result.stderr
    assert "workspace" not in (tmp_path / "actions.jsonl").read_text()


def test_host_supplies_cwd(tmp_path):
    event = json.loads((EXAMPLES / "status.json").read_bytes())
    event["tool_input"]["command"] = "git status --short"
    for cwd, expected in [("/workspace", "allow"), ("/other", "review"), (None, "error")]:
        result = assess(
            config(tmp_path), json.dumps(dict(event, cwd=cwd)).encode(), source="claude_code"
        )
        assert result["verdict"] == expected


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["foo"] * 65,
        ["x" * 4097],
        ["A=B"],
        ["case"],
        ["x", "word with space"],
        ["pwd", "a&&b"],
        ["git", ""],
        [None],
        [["nested"]],
        ["pwd", 1],
    ],
)
def test_rule_word_limits(argv):
    from gjallarhorn.shell import from_rule

    with pytest.raises(ValueError):
        from_rule({"argv": argv}, allow=True)


def test_literal_rules_round_trip_through_host_parser():
    from itertools import product

    from gjallarhorn.shell import from_rule, parse

    for argv in (["x" * 4096], ["x"] * 64, ["git", "--format=a", "./a-b", "=+", "--"], ["./if"]):
        rule = from_rule({"argv": argv}, allow=True)
        assert parse(rule.command).steps == (" ".join(argv),)
    for operators in product((";", "&&", "||", "|"), repeat=3):
        rule = from_rule(
            {
                "steps": [["pwd"], ["git", "status"], ["date"], ["whoami"]],
                "operators": list(operators),
            },
            allow=True,
        )
        chain = parse(rule.command)
        assert chain.render() == rule.command
        assert chain.operators == operators
        assert chain.steps == ("pwd", "git status", "date", "whoami")


def test_v3_scoped_chain_applies_to_the_complete_request_only():
    raw = b"""version=3
revision="scoped"
[[rules]]
id="inspection"
effect="allow"
cwd="/workspace"
steps=[["git","branch","--show-current"],["git","diff","--stat"]]
operators=["&&"]
"""
    policy = Policy.parse(raw)
    command = "git branch --show-current && git diff --stat"
    assert policy.evaluate(Bash(command, "/workspace")).verdict == "allow"
    for other in (None, "/workspace/nested", "/elsewhere"):
        assert policy.evaluate(Bash(command, other)).verdict == "review"
    for variant in (
        "git diff --stat",
        command.replace("&&", "|"),
        command + " ; pwd",
        command.replace("--stat", "--name-only"),
    ):
        assert policy.evaluate(Bash(variant, "/workspace")).verdict == "review"
    for invalid in (
        raw.replace(b"version=3", b"version=2"),
        raw.replace(b"allow", b"deny"),
        raw.replace(b"allow", b"review"),
        raw.replace(b"/workspace", b"relative"),
    ):
        with pytest.raises(ValueError):
            Policy.parse(invalid)
    restriction = b'version=3\nrevision="stop"\nrules=[{id="stop",effect="deny",argv=["git","diff","--stat"]}]'

    assert (
        replace(policy, baseline=Policy.parse(restriction, deny_only=True))
        .evaluate(Bash(command, "/workspace"))
        .reason
        == "organization_deny"
    )
    assert (
        Policy.parse(raw + b'\n[classes]\n"git.inspect"="deny"')
        .evaluate(Bash(command, "/workspace"))
        .reason
        == "class_rule"
    )


def test_literal_prefix_keeps_organization_veto_on_partial_parse():
    baseline = Policy.parse(
        b'version=2\nrevision="org"\nrules=[{id="stop",argv=["pwd"],effect="deny"}]',
        deny_only=True,
    )
    policy = replace(TEAM, baseline=baseline)
    for command in ('pwd && echo "$HOME"', 'pwd; echo "'):
        result = policy.evaluate(Bash(command))
        assert result.reason == "organization_deny"
        assert result.rule_id == "stop"
    assert policy.evaluate(Bash('git status --short; echo "')).reason == "unclassified"


def test_partial_analysis_keeps_recognized_trailing_veto():
    baseline = Policy.parse(
        b'version=3\nrevision="org"\nrules=[{id="stop",argv=["pwd"],effect="deny"}]',
        deny_only=True,
    )
    policy = replace(TEAM, baseline=baseline)
    for command in ('echo "$HOME"; pwd', 'echo "value" && "pwd"', "echo a; " * 12 + "pwd"):
        assert policy.evaluate(Bash(command)).reason == "organization_deny"
    assert policy.evaluate(Bash('echo "$HOME"; whoami')).reason == "unclassified"


def test_legacy_rule_requires_visible_command():
    with pytest.raises(ValueError, match="printable"):
        Policy.parse(
            'revision="one"\nrules=[{id="yes",command="pw\u200bd",effect="allow"}]'.encode()
        )


@pytest.mark.parametrize("separator", ["\t", "\n", "\u00a0"])
def test_legacy_whitespace_is_exact(separator):
    import json

    command = "echo" + separator + "demo"
    raw = f'revision="one"\nrules=[{{id="yes",command={json.dumps(command)},effect="allow"}}]'
    policy = Policy.parse(raw.encode())
    assert policy.evaluate(Bash(command)).verdict == Verdict.ALLOW
    assert policy.evaluate(Bash("echo demo")).verdict != Verdict.ALLOW


@pytest.mark.parametrize("space", ["\u202f", "\u00a0", "\u3000", "\u200c", "\u200d"])
def test_screenshot_path(space):
    path = f"/Users/me/Desktop/Screenshot 2026-12-30 at 10.15.00{space}AM.png"
    assert parse_action({"kind": "file.read", "path": path}).path == path
    assert Bash("git status", f"/work/a{space}b").cwd == f"/work/a{space}b"
    for other in ("\n", "\u202e", "\u200b"):
        with pytest.raises(ValueError):
            parse_action({"kind": "file.read", "path": path + other})


def test_tilde_in_long_windows_name():
    path = "c:/work/quarterly-report~2025.txt"
    assert parse_action({"kind": "file.read", "path": path}).path == path
    for short in ("c:/work/SECRET~1.txt", "c:/SEC~1234/a"):
        with pytest.raises(ValueError):
            parse_action({"kind": "file.read", "path": short})


@pytest.mark.parametrize("path", ["C:/x/İSECRE~1", "C:/x/SECRET~1.İAB", r"C:\x\İSECRE~1\a"])
def test_windows_short_name_before_lowercasing(path):
    with pytest.raises(ValueError, match="long file name"):
        parse_action({"kind": "file.read", "path": path})
