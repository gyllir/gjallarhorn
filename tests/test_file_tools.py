# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import hashlib
import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from gjallarhorn.cli import run_hook

CLI = Path(sys.executable).with_name("gjallarhorn")
CONTENT = "Järnviðr\n"


def config(root, mode="enforce"):
    path = root / "local.toml"
    path.write_text(f'mode="{mode}"\naudit="events.jsonl"\npolicy="policy.toml"\n')
    digest = hashlib.sha256(CONTENT.encode()).hexdigest()
    (root / "policy.toml").write_text(f'''version=2
revision="test"
[[rules]]
id="document"
effect="allow"
action={{kind="file.read",path="/workspace/private.txt"}}
[[rules]]
id="result"
effect="allow"
action={{kind="file.write",path="/workspace/result.txt",sha256="{digest}"}}
''')
    return path


def event(tool, **fields):
    return json.dumps(
        {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": fields}
    ).encode()


def test_explicit_registration_and_execution(tmp_path):
    path = config(tmp_path)
    output = subprocess.check_output(
        [
            CLI,
            "claude-settings",
            "--config",
            path,
            "--tool",
            "Bash",
            "--tool",
            "Read",
            "--tool",
            "Write",
        ]
    )
    handlers = json.loads(output)["hooks"]["PreToolUse"]
    assert [h["matcher"] for h in handlers] == ["^Bash$", "^Read$", "^Write$"]
    for row, tool, raw in [
        (handlers[1], "Read", event("Read", file_path="/workspace/private.txt")),
        (handlers[2], "Write", event("Write", file_path="/workspace/result.txt", content=CONTENT)),
    ]:
        hook = row["hooks"][0]
        assert hook["onFailure"] == "block"
        argv = shlex.split(hook["command"])
        assert argv[-2:] == ["--tool", tool]
        assert subprocess.check_output(argv, input=raw) == b""
        assert json.loads(run_hook(path, raw))["hookSpecificOutput"]["permissionDecision"] == "deny"
    audit = (tmp_path / "events.jsonl").read_text()
    assert (
        "workspace" not in audit
        and "J\\u00e4rn" not in audit
        and hashlib.sha256(CONTENT.encode()).hexdigest() not in audit
    )


@pytest.mark.parametrize(
    "source,raw,reason",
    [
        (
            "claude_write",
            event("Write", file_path="/workspace/result.txt", content=CONTENT + " "),
            "no_match",
        ),
        (
            "claude_write",
            event("Write", file_path="/workspace/result.txt", content=CONTENT, sha256="fake"),
            "invalid_event",
        ),
        (
            "claude_write",
            event("Write", file_path="/workspace/result.txt", content="\0"),
            "invalid_event",
        ),
        (
            "claude_write",
            event("Write", file_path="/workspace/result.txt", content=None),
            "invalid_event",
        ),
        ("claude_write", event("Read", file_path="/workspace/private.txt"), "invalid_event"),
        ("claude_read", event("Read", file_path="/workspace/../private.txt"), "invalid_event"),
        (
            "claude_read",
            event("Read", file_path="/workspace/private.txt", offset=-1),
            "invalid_event",
        ),
        ("claude_read", event("Bash", command="pwd"), "invalid_event"),
        ("claude_read", event("Read", file_path="private.txt"), "invalid_event"),
        ("claude_read", event("Read", file_path="/workspace/another.txt"), "no_match"),
        ("claude_read", b" " * 1048577, "invalid_event"),
    ],
)
def test_unmodeled_file_options_and_changed_bytes(tmp_path, source, raw, reason):
    output = run_hook(config(tmp_path), raw, source=source)
    assert json.loads(output)["hookSpecificOutput"]["permissionDecision"] == "deny"
    record = json.loads((tmp_path / "events.jsonl").read_text())
    assert record["reason"] == reason
    assert "workspace" not in output + str(record)


@pytest.mark.parametrize("tool", ["Read", "Write"])
def test_no_file_delegation(tmp_path, tool):
    path = config(tmp_path, "delegate")
    failed = subprocess.run(
        [CLI, "claude-settings", "--config", path, "--tool", tool], check=False, capture_output=True
    )
    assert failed.returncode == 1 and not failed.stdout
    raw = event("Read", file_path="/workspace/private.txt")
    assert "unsupported_mode" in run_hook(path, raw, source="claude_" + tool.lower())
    assert not run_hook(config(tmp_path, "observe"), b"{}", source="claude_" + tool.lower())


def test_mcp_exact_arguments_and_names(tmp_path):
    path = config(tmp_path)
    (tmp_path / "policy.toml").write_text(
        (Path(__file__).parents[1] / "examples/actions.toml").read_text()
    )
    fragment = subprocess.check_output([CLI, "claude-settings", "--config", path, "--tool", "MCP"])
    (handler,) = json.loads(fragment)["hooks"]["PreToolUse"]
    assert handler["matcher"] == "^mcp__"
    args = shlex.split(handler["hooks"][0]["command"])
    raw = event("mcp__inventory__list", archived=False, limit=3)
    assert subprocess.check_output(args, input=raw) == b""
    for changed in (
        event("mcp__inventory__list", archived=False, limit=4),
        event("mcp__backup__list", archived=False, limit=3),
        event("mcp__inventory__other", archived=False, limit=3),
        event("mcp__inventory__list", archived=False, limit=3, unexpected=True),
        event("mcp__inventory___list", archived=False, limit=3),
        event("mcp__inventory__list__suffix", archived=False, limit=3),
        event("mcp__inventory", limit=3),
        event("Read", file_path="/workspace/README.md"),
        json.dumps(dict(json.loads(raw), mcp_server_name="other")).encode(),
    ):
        result = run_hook(path, changed, source="claude_mcp")
        assert json.loads(result)["hookSpecificOutput"]["permissionDecision"] == "deny"
    rows = (tmp_path / "events.jsonl").read_text()
    assert "inventory" not in rows and "archived" not in rows
    assert "unsupported_mode" in run_hook(config(tmp_path, "delegate"), raw, source="claude_mcp")


@pytest.mark.parametrize(
    "fields",
    [
        {"offset": 0},
        {"offset": 1},
        {"limit": 2},
        {"offset": 3, "limit": 4},
        {"allow_large": True},
        {"pages": "1-3"},
    ],
)
def test_read_range_keeps_path_policy(tmp_path, fields):
    cfg = config(tmp_path)
    for name, allowed in (("private", True), ("other", False)):
        raw = event("Read", file_path=f"/workspace/{name}.txt", **fields)
        assert (run_hook(cfg, raw, source="claude_read") == "") == allowed


@pytest.mark.parametrize(
    "fields",
    [
        {"offset": True},
        {"limit": 0},
        {"limit": "1"},
        {"offset": 1, "unknown": True},
        {"allow_large": 1},
        {"pages": 3},
    ],
)
def test_read_range_requires_positive_numbers(tmp_path, fields):
    raw = event("Read", file_path="/workspace/private.txt", **fields)
    assert "invalid_event" in run_hook(config(tmp_path), raw, source="claude_read")
