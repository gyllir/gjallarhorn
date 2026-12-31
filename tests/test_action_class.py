# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
from pathlib import Path

import pytest

from gjallarhorn.action_class import CLASSES, LITERALS, classify
from gjallarhorn.actions import Bash, FilePatch, parse_action
from gjallarhorn.catalog import CATALOG, categories, describe
from gjallarhorn.hook import assess
from gjallarhorn.shell import parse

CASES = [
    json.loads(line)
    for line in Path(__file__).with_name("gstack_incidents.jsonl").read_text().splitlines()
]


@pytest.mark.parametrize(
    "command,expected",
    [
        ("git status", "git.status.plain"),
        ("git status --short", "git.status.short"),
        ("git   status -s", "git.status.s"),
        ("git status --short --branch", "git.status.short_branch"),
        ("git status private", "git.status.other"),
        ("git status && echo private", "shell.chain"),
        ("git status '--short'", "shell.unsupported"),
        ("private secret", "shell.other"),
        ("command -v git", "shell.unsupported"),
        ("git status && terraform destroy", "infra.destroy"),
        ("git log && git clean -fd", "git.clean"),
        ("git diff && git push --force", "git.force"),
    ],
)
def test_fixed_vocabulary(command, expected):
    assert classify(Bash(command)) == expected
    assert expected in CLASSES["shell.exec"]


@pytest.mark.parametrize(
    "command,expected",
    [
        ("cd demo\nterraform destroy", "infra.destroy"),
        ("terraform destroy & wait", "infra.destroy"),
        ("if true; then terraform destroy; fi", "infra.destroy"),
        ('cd "$DIR"\nkubectl delete pvc demo', "cluster.volume"),
        ("cat .env | xargs echo\nls", "file.secret"),
        ('rm -rf "demo dir"\nterraform destroy', "file.remove"),
        ('curl -sO "$URL"; rm -rf "$HOME"', "file.system"),
        ('curl -sO "$URL"; rm -rf "$DIR"', "file.remove"),
        # A literal bucket would suggest an allow rule for the wrong command.
        ("git status\nls", "shell.unsupported"),
        ('git status "demo"', "shell.unsupported"),
        ("command -v curl && curl https://example.org/a && rm -rf build", "file.remove"),
    ],
)
def test_incomplete_commands_report_the_most_specific_class(command, expected):
    action = Bash(command)
    assert classify(action) == expected
    assert expected in CLASSES["shell.exec"]
    if expected in CATALOG and not expected.startswith("shell."):
        assert describe(action)["category"] == expected


def test_incomplete_command_keeps_the_matching_rule_explanation():
    action = Bash('curl -sO "$URL"; rm -rf "$HOME"')
    assert describe(action, "network.download")["category"] == "network.download"
    assert describe(action, language="de")["category"] == "file.system"


def test_no_incomplete_command_gets_a_class_the_server_rejects():
    allowed = CLASSES["shell.exec"] - set(LITERALS.values())
    for case in CASES:
        for command in (case["command"], f"cd demo\n{case['command']}", f'{case["command"]} "a b"'):
            action = Bash(command)
            if not parse(command):
                assert classify(action) in allowed, command


@pytest.mark.parametrize(
    "data,expected",
    [
        ({"kind": "file.read", "path": "/private"}, "file.read"),
        ({"kind": "file.write", "path": "/private", "sha256": "0" * 64}, "file.write"),
        ({"kind": "http.request", "method": "HEAD", "url": "https://private"}, "http.head"),
        ({"kind": "mcp.call", "server": "private", "tool": "tool", "arguments": {}}, "mcp.call"),
    ],
)
def test_non_shell_classes(data, expected):
    assert classify(parse_action(data)) == expected


@pytest.mark.parametrize(
    "path",
    [
        "/etc/hosts",
        "/usr/lib/a.so",
        "C:/Windows/System32/drivers/etc/hosts",
        "/etc/gjallarhorn/policy.toml",
        "/srv/app/.env",
        "/srv/app/main.py",
    ],
)
def test_no_file_action_gets_a_class_the_server_rejects(path):
    digest = "0" * 64
    for action in (
        parse_action({"kind": "file.read", "path": path}),
        parse_action({"kind": "file.write", "path": path, "sha256": digest}),
        FilePatch((path,), digest),
    ):
        assert set(categories(action)) <= CLASSES[action.kind]


@pytest.mark.parametrize("kind", ["file.write", "file.edit", "file.patch"])
def test_windows_system_changes(kind):
    def changes(path):
        target = {"paths": [path]} if kind == "file.patch" else {"path": path}
        return categories(parse_action({"kind": kind, "sha256": "0" * 64, **target}))

    path = r"C:\Windows\System32\drivers\etc\hosts"
    assert "file.system" in changes(path)
    assert "file.system" in changes(r"D:\Program Files\App\app.exe")
    assert "file.system" not in changes(r"C:\Users\demo\work\hosts")
    assert "file.system" not in changes(r"C:\WindowsOld\hosts")
    assert "file.system" not in categories(parse_action({"kind": "file.read", "path": path}))


def test_windows_patch_checks_each_path_case_insensitively():
    action = FilePatch(("C:/Work/file", "C:/Windows/System32/drivers/etc/hosts"), "0" * 64)
    assert "file.system" in categories(action)


@pytest.mark.parametrize("mode", ["observe", "enforce", "delegate"])
def test_audit_covers_every_grey_or_denied_attempt(tmp_path, mode):
    path = tmp_path / "device.toml"
    path.write_text(f'mode="{mode}"\npolicy="policy.toml"\naudit="events"')
    (tmp_path / "policy.toml").write_text(
        'revision="A"\nrules=[{id="a",command="pwd",effect="allow"},'
        '{id="b",command="git status",effect="deny"}]'
    )
    for command in ["pwd", "git status", "git status -s", "git status -s", "private"]:
        raw = json.dumps({"kind": "shell.exec", "command": command}).encode()
        assess(path, raw, source="action_json")
    assess(path, b"{}", source="action_json")
    audit = (tmp_path / "events").read_text()
    rows = [json.loads(line) for line in audit.splitlines()]
    assert [row.get("action_class") for row in rows] == [
        None,
        "git.status.plain",
        "git.status.s",
        "git.status.s",
        "shell.other",
        "unparsed",
    ]
    assert len({row["request_id"] for row in rows}) == 6
    assert [row["verdict"] for row in rows] == [
        "allow",
        "deny",
        "review",
        "review",
        "review",
        "error",
    ]
    assert {row["response"] for row in rows[1:]} == {"continue" if mode == "observe" else "block"}
    assert "private" not in audit and "git status" not in audit
