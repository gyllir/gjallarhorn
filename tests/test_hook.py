# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import UUID

import pytest

from gjallarhorn import claude, cli
from gjallarhorn.local import Config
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
    if mode == "observe" and not policy:
        notice = json.loads(result.stdout)
        assert set(notice) == {"systemMessage"} and "invalid_policy" in notice["systemMessage"]
        decision = "continue"
    else:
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
    if sys.platform != "win32":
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


@pytest.mark.parametrize(
    "option",
    [
        {"run_in_background": "false"},
        {"dangerouslyDisableSandbox": True},
        {"timeout": True},
        {"timeout": -1},
        {"description": {}},
        {"unsupported_option": True},
    ],
)
def test_unmodeled_execution_options_are_not_delegated(tmp_path, option):
    data = json.loads(EVENT)
    data["tool_input"].update(option)
    assert (
        outcome(cli.run_hook(setup_config(tmp_path, "delegate"), json.dumps(data).encode()))
        == "deny"
    )


@pytest.mark.parametrize("background", [False, True])
def test_documented_metadata_keeps_the_decision(tmp_path, background):
    data = json.loads(EVENT)
    data["tool_input"].update(
        description="private info", timeout=120000, run_in_background=background
    )
    assert (
        outcome(cli.run_hook(setup_config(tmp_path, "delegate"), json.dumps(data).encode()))
        == "allow"
    )
    assert "private info" not in str(audit(tmp_path))


def test_background_command_is_still_denied(tmp_path):
    data = json.loads(EVENT)
    data["tool_input"]["run_in_background"] = True
    raw = json.dumps(data).encode()
    assert outcome(cli.run_hook(setup_config(tmp_path, "enforce", DENY), raw)) == "deny"
    assert audit(tmp_path)[0]["reason"] == "matched"


@pytest.mark.parametrize(
    "option,named",
    [
        ("dangerouslyDisableSandbox", "keep the sandbox enabled"),
        ("new_option", "Unsupported option new_option. Retry without it"),
        ("secret text\n", "(unprintable name)"),
    ],
)
def test_unsupported_option_names_the_way_out(tmp_path, option, named):
    data = json.loads(EVENT)
    data["tool_input"].update({option: "private-value", "command": "private-command"})
    result = cli.run_hook(setup_config(tmp_path, "enforce"), json.dumps(data).encode())
    assert outcome(result) == "deny"
    assert named in result and "invalid_event" in result
    assert "private" not in result and "secret" not in result


@pytest.mark.parametrize("value", [["echo", "Confidential"], "Confidential", None])
def test_malformed_input_is_never_repeated(tmp_path, value):
    data = {**json.loads(EVENT), "tool_input": value}
    result = cli.run_hook(setup_config(tmp_path, "enforce"), json.dumps(data).encode())
    assert outcome(result) == "deny" and "invalid_event" in result
    assert "Confidential" not in result and "Unsupported option" not in result


@pytest.mark.parametrize("audit_name", ["local.toml", "rules.toml", "./rules.toml"])
def test_audit_cannot_clobber_its_inputs(tmp_path, audit_name):
    path = setup_config(tmp_path)
    path.write_text(path.read_text().replace("events.jsonl", audit_name))
    before = path.read_bytes()
    assert outcome(cli.run_hook(path, EVENT)) == "deny"
    assert path.read_bytes() == before
    assert (tmp_path / "rules.toml").read_bytes() == ALLOW


def test_reject_fifo_instead_of_waiting_for_a_writer(tmp_path):
    import os

    path = setup_config(tmp_path)
    path.write_text(path.read_text().replace("rules.toml", "pipe"))
    os.mkfifo(tmp_path / "pipe")
    result = subprocess.run(
        [Path(sys.executable).with_name("gjallarhorn"), "hook", "--config", path],
        input=EVENT,
        timeout=5,
        capture_output=True,
        check=True,
    )
    assert outcome(result.stdout) == "deny"


@pytest.mark.parametrize(
    "reason", ["missing_file", "file_permissions", "link", "invalid_toml", "shell_rule_format"]
)
def test_validate_safe_hints(tmp_path, monkeypatch, capsys, reason):
    cfg = setup_config(tmp_path)
    rules = tmp_path / "rules.toml"
    if reason == "missing_file":
        rules.unlink()
    elif reason == "file_permissions":
        rules.chmod(0o660)
    elif reason == "link":
        rules.rename(tmp_path / "real.toml")
        rules.symlink_to("real.toml")
        reason = "file_permissions"
    elif reason == "invalid_toml":
        rules.write_text("private-input = [")
    else:
        rules.write_text(
            'version=3\nrevision="r1"\nrules=[{id="a",effect="review",command="private-input"}]'
        )
    monkeypatch.setattr(sys, "argv", ["gjallarhorn", "validate", "--config", str(cfg)])
    assert cli.main() == 1
    message = capsys.readouterr().err
    assert f"Invalid policy [{reason}:" in message
    assert "private-input" not in message and str(tmp_path) not in message


@pytest.mark.parametrize(
    ("change", "place"),
    [
        (("rules.toml", 'effect = "deny"', 'effect = "private-input"'), "See rule 1"),
        (("rules.toml", "revision", "[classes]\n#"), "See the top-level keys"),
        (("rules.toml", "[[", "[[["), "at line "),
        (("config.toml", 'mode = "', 'mode = "private-input'), "See mode"),
        (("rules.toml", "[[rules]]", "[x]\n['at line 9, column 9']\n[x]\n[[rules]]"), "at line 4,"),
        (("rules.toml", '"ls"\n', '"ls'), "at end of document"),
        (("rules.toml", "", "\ufeff"), "without a byte order mark at line 1, column 1"),
    ],
)
def test_validate_names_the_place(tmp_path, monkeypatch, capsys, change, place):
    cfg = setup_config(tmp_path)
    (tmp_path / "rules.toml").write_text(
        'revision = "r1"\n[[rules]]\nid = "a"\neffect = "deny"\ncommand = "ls"\n'
    )
    file = cfg if change[0] == "config.toml" else tmp_path / change[0]
    text = file.read_text()
    assert change[1] in text
    file.write_text(text.replace(change[1], change[2], 1), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["gjallarhorn", "validate", "--config", str(cfg)])
    assert cli.main() == 1
    message = capsys.readouterr().err
    assert place in message and "private-input" not in message


def test_only_own_notes_are_shown():
    from gjallarhorn.local import validation_hint
    from gjallarhorn.policy import at

    error = ValueError()
    error.add_note("when serializing dict item 'private-input'")
    with pytest.raises(ValueError), at("rule 1"):
        raise error
    assert validation_hint(error).endswith("required fields. See rule 1")


def test_operator_errors_name_the_place_or_certificate_problem():
    import ssl

    from gjallarhorn.local import error_hint
    from gjallarhorn.policy import at

    error = ValueError("private-input")
    assert error_hint(error) == ""
    with pytest.raises(ValueError), at("rule 1"):
        raise error
    assert error_hint(error) == ". See rule 1"
    refused = ssl.SSLCertVerificationError(1, "private-input")
    assert error_hint(refused) == ""
    refused.verify_message = "CA cert does not include key usage extension"
    assert error_hint(refused) == ". CA cert does not include key usage extension"
    refused.verify_message = "Hostname mismatch, certificate is not valid for 'private-input'."
    assert error_hint(refused) == ". Hostname mismatch"


def test_guard_without_reviewer_is_named(tmp_path, monkeypatch, capsys):
    cfg = setup_config(tmp_path, "guard")
    monkeypatch.setattr(sys, "argv", ["gjallarhorn", "validate", "--config", str(cfg)])
    assert cli.main() == 0
    assert "Without a [reviewer]" in capsys.readouterr().err


def test_validate_warns_about_the_audit(tmp_path, monkeypatch, capsys):
    cfg = setup_config(tmp_path)
    monkeypatch.setattr(sys, "argv", ["gjallarhorn", "validate", "--config", str(cfg)])
    audit = Config.load(cfg).audit
    assert cli.main() == 0
    assert "audit" not in capsys.readouterr().err and not audit.exists()
    # A directory in its place fails on every system. Modes mean nothing on Windows.
    audit.mkdir()
    assert cli.main() == 0
    assert "cannot write the audit file" in capsys.readouterr().err


def test_plan_explains_legacy_command_field(monkeypatch, capsys):
    pytest.importorskip("cryptography")
    from gjallarhorn import control

    def parse_candidate(args):
        Policy.parse(
            b'version=3\nrevision="r1"\nrules=[{id="a",effect="deny",command="private-input"}]'
        )

    monkeypatch.setattr(control, "remote", parse_candidate)
    assert (
        control.main(
            [
                "plan",
                "--team",
                "B",
                "--policy",
                "candidate",
                "--cases",
                "cases",
                "--token-file",
                "token",
            ]
        )
        == 1
    )
    message = capsys.readouterr().err
    assert "shell_rule_format" in message and "argv" in message and "private-input" not in message


def test_observe_missing_policy_notifies_without_granting(tmp_path):
    cfg = setup_config(tmp_path, "observe")
    (tmp_path / "rules.toml").unlink()
    result = json.loads(cli.run_hook(cfg, EVENT.replace(b"git status", b"private-input")))
    assert set(result) == {"systemMessage"}
    assert "invalid_policy" in result["systemMessage"]
    assert "validate" in result["systemMessage"]
    assert "private-input" not in result["systemMessage"]
    assert audit(tmp_path)[0]["response"] == "continue"
