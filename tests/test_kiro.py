# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Contract tests on synthetic input. No Kiro process is involved."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).parents[1] / "examples"
SAMPLE = (EXAMPLES / "kiro-status.json").read_bytes()


def replay(tmp_path, raw, *, mode="enforce", team="a"):
    path = tmp_path / "replay.toml"
    path.write_text(f'mode="{mode}"\npolicy="policy.toml"\naudit="events.jsonl"\n')
    (tmp_path / "policy.toml").write_bytes((EXAMPLES / f"team-{team}.toml").read_bytes())
    p = subprocess.run(
        [Path(sys.executable).with_name("gjallarhorn"), "kiro-replay", "--config", path],
        input=raw,
        check=False,
        capture_output=True,
        cwd=tmp_path,
        timeout=10,
    )
    assert not p.stdout
    audit = (tmp_path / "events.jsonl").read_bytes()
    assert all(value not in audit + p.stderr for value in (b"secret", b"git status"))
    record = json.loads(audit)
    assert record["source"] == "kiro_replay"
    if record["response"] == "block":
        assert p.returncode == 2 and record["request_id"].encode() in p.stderr
    else:
        assert record["response"] == "continue" and p.returncode == 0 and not p.stderr
    return record


@pytest.mark.parametrize("name", [b"execute_bash", b"execute_cmd", b"shell"])
@pytest.mark.parametrize(
    "team,verdict,response", [("a", "allow", "continue"), ("b", "deny", "block")]
)
def test_command_reaches_policy_for_every_alias(tmp_path, name, team, verdict, response):
    record = replay(tmp_path, SAMPLE.replace(b"execute_bash", name), team=team)
    assert (record["verdict"], record["response"], record["rule_id"]) == (
        verdict,
        response,
        "status",
    )


@pytest.mark.parametrize(
    "raw",
    [
        SAMPLE.replace(b"tool_input", b"parameters"),
        SAMPLE.replace(b'"tool_input":', b'"parameters":{"command":"secret"},"tool_input":'),
        SAMPLE.replace(b'"command":', b'"command":"secret","command":'),
        SAMPLE.replace(b'"command":', b'"unknown":true,"command":'),
        SAMPLE.replace(b'"git status"', b"false"),
        SAMPLE.replace(b'"git status"', b'""'),
        SAMPLE.replace(b"execute_bash", b"Bash"),
        SAMPLE.replace(b"PreToolUse", b"PostToolUse"),
        b"{",
        b" " * (1024 * 1024) + SAMPLE,
    ],
)
def test_invalid_event_blocks_without_policy_match(tmp_path, raw):
    record = replay(tmp_path, raw)
    assert record["reason"] == "invalid_event" and record["response"] == "block"
    assert record["revision"] is None


@pytest.mark.parametrize(
    "mode,raw,reason,response",
    [
        ("delegate", SAMPLE, "unsupported_mode", "block"),
        ("observe", b"{}", "invalid_event", "continue"),
        ("observe", SAMPLE, "matched", "continue"),
        ("enforce", SAMPLE.replace(b"git status", b"secret"), "no_match", "block"),
    ],
)
def test_replay_does_not_delegate(tmp_path, mode, raw, reason, response):
    record = replay(tmp_path, raw, mode=mode, team="b" if mode == "observe" else "a")
    assert (record["reason"], record["response"]) == (reason, response)


# Reconstructed from a shell event recorded from Kiro CLI 3.11.0 (examples/kiro-live.json).
# Kiro sends every field of the shell tool input and uses null for the unset ones.
LIVE = (EXAMPLES / "kiro-live.json").read_bytes()


def live(*, drop=(), drop_event=(), **tool):
    event = json.loads(LIVE)
    event["tool_input"].update(tool)
    for key in drop:
        del event["tool_input"][key]
    for key in drop_event:
        del event[key]
    return json.dumps(event).encode()


@pytest.mark.parametrize(
    "tool",
    [{}, {"cwd": "/home/dev/ws"}, {"start_in_background": False}, {"timeout": 30}],
)
def test_live_event_reaches_policy(tmp_path, tool):
    record = replay(tmp_path, live(**tool))
    assert (record["verdict"], record["response"], record["rule_id"]) == (
        "allow",
        "continue",
        "status",
    )


@pytest.mark.parametrize(
    "raw",
    [
        live(unexpected=1),
        live(start_in_background=True),
        live(start_in_background=0),
        live(timeout=0),
        live(timeout="5"),
        live(timeout=True),
        live(cwd="/tmp"),
        live(drop_event=["cwd"], cwd="/home/dev/ws"),
        live(description=5),
        live(command=5),
        live(drop=["command"]),
    ],
)
def test_live_event_with_an_unsafe_option_blocks(tmp_path, raw):
    record = replay(tmp_path, raw)
    assert record["reason"] == "invalid_event" and record["response"] == "block"
    assert record["revision"] is None
