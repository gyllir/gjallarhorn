import json
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import UUID

import pytest

from gjallarhorn import claude, cli
from gjallarhorn.policy import Policy

EXAMPLES = Path(__file__).parents[1] / "examples"
EVENT = (EXAMPLES / "status.json").read_bytes()
ALLOW = (EXAMPLES / "team-a.toml").read_bytes()
DENY = (EXAMPLES / "team-b.toml").read_bytes()


def setup_config(root, mode="enforce", policy=ALLOW):
    config = root / "local.toml"
    config.write_text(f'mode = "{mode}"\npolicy = "rules.toml"\naudit = "events.jsonl"\n')
    (root / "rules.toml").write_bytes(policy)
    return config


def audit(root):
    return [json.loads(s) for s in (root / "events.jsonl").read_text().splitlines()]


def outcome(output):
    if not output:
        return "continue"
    hook = json.loads(output)["hookSpecificOutput"]
    assert hook["hookEventName"] == "PreToolUse"
    return hook["permissionDecision"]


@pytest.mark.parametrize("mode", ["enforce", "observe", "delegate"])
@pytest.mark.parametrize(
    "policy,event,verdict",
    [
        (ALLOW, EVENT, "allow"),
        (DENY, EVENT, "deny"),
        (ALLOW, EVENT.replace(b"git status", b"git status && pwd"), "review"),
        (ALLOW, b"{}", "error"),
        (b"", EVENT, "error"),
    ],
)
def test_protocol(tmp_path, mode, policy, event, verdict):
    cfg = setup_config(tmp_path, mode, policy)
    result = subprocess.run(
        [Path(sys.executable).with_name("gjallarhorn"), "hook", "--config", str(cfg)],
        input=event,
        capture_output=True,
        check=True,
        cwd=tmp_path,
    )
    assert not result.stderr
    decision = outcome(result.stdout)
    if mode == "observe" or (mode == "enforce" and verdict == "allow"):
        assert decision == "continue"
    elif mode == "delegate" and verdict == "allow":
        assert decision == "allow"
    else:
        assert decision == "deny"
    (record,) = audit(tmp_path)
    assert UUID(record["request_id"]).version == 4
    assert record["mode"] == mode and record["verdict"] == verdict
    assert (
        record["response"]
        == {"deny": "block", "allow": "approve", "continue": "continue"}[decision]
    )
    assert (
        record["revision"] == ("A1" if policy == ALLOW else "B1")
        if verdict != "error"
        else record["revision"] is None
    )
    assert record["rule_id"] == ("status" if verdict in ("allow", "deny") else None)
    assert "git status" not in json.dumps(record)
    assert stat.S_IMODE((tmp_path / "events.jsonl").stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\xff",
        b"[]",
        b"{bad",
        b"[" * 2000,
        b"a" * (claude.MAX_EVENT + 1),
        EVENT.replace(b"PreToolUse", b"PostToolUse"),
        EVENT.replace(b"Bash", b"shell"),
        EVENT.replace(b"tool_input", b"parameters"),
        EVENT.replace(b"command", b"unknown"),
        EVENT.replace(b'"git status"', b"null"),
        EVENT.replace(b'"git status"', b"NaN"),
        EVENT.replace(b"git status", b" "),
        EVENT.replace(b"git status", rb"\ud800"),
        EVENT.replace(b"git status", rb"git status\u0000"),
        EVENT.replace(b'"git status"', b'"x","command":"git status"'),
    ],
)
def test_malformed_events_never_approved(tmp_path, payload):
    assert outcome(cli.run_hook(setup_config(tmp_path, "delegate"), payload)) == "deny"
    assert audit(tmp_path)[0]["reason"] == "invalid_event"


def test_input_cannot_select_mode_or_policy(tmp_path):
    payload = dict(json.loads(EVENT), mode="delegate", policy="team-a", team="A", decision="allow")
    assert (
        outcome(cli.run_hook(setup_config(tmp_path, policy=DENY), json.dumps(payload).encode()))
        == "deny"
    )


@pytest.mark.parametrize(
    "policy",
    [
        b"",
        b'revision="one"\nrules=[]',
        ALLOW + ALLOW,
        ALLOW.replace(b"allow", b"error"),
        ALLOW.replace(b"effect", b"verdict"),
        ALLOW + b"extra=true\n",
        ALLOW.replace(b"status", b"!"),
        ALLOW.replace(b"git status", b""),
        ALLOW + DENY.split(b"\n", 1)[1],
    ],
)
def test_invalid_policy_is_rejected(policy):
    with pytest.raises(ValueError):
        Policy.parse(policy)


@pytest.mark.parametrize("first,second", [(ALLOW, DENY), (DENY, ALLOW)])
def test_deny_wins_in_any_order(tmp_path, first, second):
    rules = first + second.split(b"\n", 1)[1].replace(b'"status"', b'"second"')
    assert outcome(cli.run_hook(setup_config(tmp_path, "delegate", rules), EVENT)) == "deny"


@pytest.mark.parametrize("bad", ['"false"', "false", "true", '"auto"', "42"])
def test_bad_mode_does_not_observe(tmp_path, bad):
    cfg = setup_config(tmp_path)
    cfg.write_text(cfg.read_text().replace('"enforce"', bad))
    assert outcome(cli.run_hook(cfg, EVENT)) == "deny"


def test_missing_policy(tmp_path):
    cfg = setup_config(tmp_path)
    (tmp_path / "rules.toml").unlink()
    assert outcome(cli.run_hook(cfg, EVENT)) == "deny"
    assert audit(tmp_path)[0]["reason"] == "invalid_policy"


def test_engine_exception_contains_no_input(tmp_path, monkeypatch):
    def fail(*args):
        raise RuntimeError("sensitive")

    monkeypatch.setattr(Policy, "evaluate", fail)
    result = cli.run_hook(setup_config(tmp_path), EVENT.replace(b"git status", b"sensitive"))
    assert outcome(result) == "deny"
    assert "sensitive" not in result + str(audit(tmp_path))
    assert audit(tmp_path)[0]["reason"] == "engine_failure"


@pytest.mark.parametrize(
    "mode,expected", [("enforce", "deny"), ("delegate", "deny"), ("observe", "continue")]
)
def test_audit_symlink_refused(tmp_path, mode, expected):
    cfg = setup_config(tmp_path, mode)
    (tmp_path / "events.jsonl").symlink_to(cfg)
    original = cfg.read_bytes()
    assert outcome(cli.run_hook(cfg, EVENT)) == expected
    assert cfg.read_bytes() == original


def test_parallel_requests(tmp_path):
    cfg = setup_config(tmp_path)
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert list(pool.map(lambda _: cli.run_hook(cfg, EVENT), range(50))) == [""] * 50
    assert len({r["request_id"] for r in audit(tmp_path)}) == 50
