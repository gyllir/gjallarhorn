# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from gjallarhorn.hook import assess
from gjallarhorn.local import Config
from gjallarhorn.policy import Policy

REPLACE = "gjallarhorn.windows.replace" if sys.platform == "win32" else "os.replace"
POLICY = """version=2
revision="v"
rules=[{id="yes",effect="allow",argv=["pwd"]},{id="no",effect="deny",argv=["date"]}]
[judge]
profile="local"
share="shape"
"""
RAW = b'{"kind":"shell.exec","command":"echo private","cwd":"/private/path"}'


@pytest.fixture
def stub():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            server.requests.append((self.path, data))
            message = {"role": "assistant", "content": server.answer}
            if self.path == "/api/chat":
                reply = {"message": message, "done": True, "done_reason": server.finish}
            else:
                reply = {"choices": [{"message": message, "finish_reason": server.finish}]}
            time.sleep(server.delay)
            self.send_response(server.status)
            self.end_headers()
            try:
                self.wfile.write(json.dumps(reply).encode())
            except BrokenPipeError:
                pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.requests = []
        server.answer = '{"verdict":"allow","risk":"low"}'
        server.delay = 0
        server.status = 200
        server.finish = "stop"
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def configure(root, stub, *, policy=POLICY, **options):
    config = root / "local.toml"
    (root / "rules.toml").write_text(policy)
    settings = {
        "profile": "local",
        "provider": "openai_chat",
        "port": stub.server_port,
        "model": "fake",
        "timeout_ms": 1500,
        "max_calls_per_day": 5,
        "cost_per_call_micros": 2,
        "max_cost_per_day_micros": 10,
    }
    settings.update(options)
    config.write_text(
        'mode="delegate"\npolicy="rules.toml"\naudit="events.jsonl"\n[judge]\n'
        + "".join(f"{key}={json.dumps(value)}\n" for key, value in settings.items())
    )
    return config


@pytest.mark.parametrize(
    "provider,endpoint", [("openai_chat", "/v1/chat/completions"), ("ollama_chat", "/api/chat")]
)
def test_review_only_redacted_and_advisory(tmp_path, stub, provider, endpoint):
    path = configure(tmp_path, stub, provider=provider)
    for command in [b"pwd", b"date", b""]:
        result = assess(path, RAW.replace(b"echo private", command), source="action_json")
        assert "advice" not in result
    assert not stub.requests
    result = assess(path, RAW, source="action_json")
    assert result["verdict"] == "review" and result["response"] == "block"
    assert result["advice"] == {"status": "ok", "verdict": "allow", "risk": "low"}
    [(url, job)] = stub.requests
    assert url == endpoint and job["model"] == "fake"
    assert json.loads(job["messages"][1]["content"]) == {
        "kind": "shell.exec",
        "argc": [2],
        "operators": [],
    }
    assert (
        "private"
        not in json.dumps(job) + json.dumps(result) + (tmp_path / "events.jsonl").read_text()
    )


def test_explicit_disclosure_excludes_context(tmp_path, stub):
    policy = POLICY.replace("shape", "command")
    path = configure(tmp_path, stub, policy=policy)
    assert assess(path, RAW, source="action_json")["advice"]["status"] == "disabled"
    path = configure(tmp_path, stub, policy=policy, allow_command=True, profile="other")
    assert assess(path, RAW, source="action_json")["advice"]["status"] == "disabled"
    assert not stub.requests
    path = configure(tmp_path, stub, policy=policy, allow_command=True)
    event = b'{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":"/secret","tool_input":{"command":"echo private","description":"secret"}}'
    assert assess(path, event, source="claude_code")["response"] == "block"
    assert "echo private" in str(stub.requests)
    assert "secret" not in str(stub.requests)
    assess(path, b'{"kind":"file.read","path":"/secret"}', source="action_json")
    assert len(stub.requests) == 2 and "secret" not in str(stub.requests)
    assert "private" not in (tmp_path / "events.jsonl").read_text()


def test_no_implicit_calls_or_replay_network(tmp_path, stub):
    path = configure(tmp_path, stub, policy=POLICY.split("[judge]")[0])
    assert "advice" not in assess(path, RAW, source="action_json")
    path = configure(tmp_path, stub)
    path.write_text(path.read_text().replace("delegate", "enforce"))
    event = b'{"hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":"echo private"}}'
    assert assess(path, event, source="kiro_replay")["verdict"] == "review"
    path.write_text(path.read_text().split("[judge]")[0])
    assert "advice" not in assess(path, RAW, source="action_json")
    assert not stub.requests


@pytest.mark.parametrize(
    "reply",
    [
        '{"verdict":"allow","risk":"high"}',
        '{"verdict":"allow","risk":"low","detail":"secret"}',
        '{"verdict":"deny","verdict":"allow","risk":"low"}',
        "{}",
        "secret",
        "x" * 65537,
        "truncated",
        "redirect",
    ],
)
def test_invalid_responses(tmp_path, stub, reply):
    if reply == "truncated":
        stub.finish = "length"
    elif reply == "redirect":
        stub.status = 302
    else:
        stub.answer = reply
    result = assess(configure(tmp_path, stub), RAW, source="action_json")
    assert len(stub.requests) == 1
    assert result["advice"] == {"status": "error"} and result["response"] == "block"
    assert "secret" not in (tmp_path / "events.jsonl").read_text()


def test_budget_and_timeout(tmp_path, stub):
    stub.delay = 1
    path = configure(tmp_path, stub, timeout_ms=250, max_calls_per_day=1)
    start = time.monotonic()
    assert assess(path, RAW, source="action_json")["advice"] == {"status": "timeout"}
    assert time.monotonic() - start < 0.9
    assert assess(path, RAW, source="action_json")["advice"] == {"status": "budget"}
    assert len(stub.requests) <= 1


def test_concurrent_budget_and_damaged_state(tmp_path, stub):
    path = configure(tmp_path, stub, max_cost_per_day_micros=3)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: assess(path, RAW, source="action_json"), range(12)))
    assert len(stub.requests) == 1
    assert sum(r["advice"]["status"] == "ok" for r in results) == 1
    assert assess(path, RAW, source="action_json")["advice"] == {"status": "budget"}
    Config.load(path).budget.write_text("")
    assert assess(path, RAW, source="action_json")["advice"] == {"status": "error"}
    assert len(stub.requests) == 1


@pytest.mark.parametrize(
    "options",
    [
        {"allow_command": "false"},
        {"port": True},
        {"timeout_ms": 2001},
        {"provider": "custom"},
        {"max_calls_per_day": -1},
        {"cost_per_call_micros": -1},
    ],
)
def test_config_rejected(tmp_path, stub, options):
    with pytest.raises((TypeError, ValueError)):
        Config.load(configure(tmp_path, stub, **options))
    with pytest.raises(ValueError):
        Policy.parse(POLICY.replace('effect="allow"', 'effect="deny"').encode(), deny_only=True)


@pytest.mark.parametrize(
    "source,tool,fields",
    [
        ("claude_read", "Read", {"file_path": "/secret.txt"}),
        ("claude_write", "Write", {"file_path": "/secret.txt", "content": "secret"}),
        ("claude_mcp", "mcp__secret__get", {"secret": "value"}),
    ],
)
def test_non_shell_data_stays_out_of_model_and_audit(tmp_path, stub, source, tool, fields):
    path = configure(tmp_path, stub, allow_command=True, policy=POLICY.replace("shape", "command"))
    path.write_text(path.read_text().replace("delegate", "enforce"))
    raw = json.dumps(
        {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": fields}
    ).encode()
    result = assess(path, raw, source=source)
    assert result["advice"]["status"] == "ok"
    assert result["response"] == "block"
    assert json.loads(stub.requests[0][1]["messages"][1]["content"]) == {"kind": result["kind"]}
    assert "secret" not in json.dumps(stub.requests) + (tmp_path / "events.jsonl").read_text()


def test_budget_creator_keeps_exclusive_initialization(tmp_path, stub, monkeypatch):
    """Pause the first writer before making its reservation visible."""
    from gjallarhorn import judge

    path = configure(tmp_path, stub, max_calls_per_day=1)
    budget = Config.load(path).budget
    created = threading.Event()
    proceed = threading.Event()
    original = judge.atomic_write

    def pause_creation(target, raw):
        assert target == budget
        created.set()
        assert proceed.wait(5)
        original(target, raw)

    monkeypatch.setattr(judge, "atomic_write", pause_creation)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(assess, path, RAW, source="action_json")
        try:
            assert created.wait(5)
            competing = assess(path, RAW, source="action_json")
            assert competing["advice"]["status"] == "error"
            assert not budget.exists()
        finally:
            proceed.set()
        assert first.result()["advice"]["status"] == "ok"
    assert assess(path, RAW, source="action_json")["advice"]["status"] == "budget"
    assert len(stub.requests) == 1


def test_budget_lock_cannot_alias_policy(tmp_path, stub):
    path = configure(tmp_path, stub)
    path.write_text(path.read_text().replace("rules.toml", "events.jsonl.budget.lock"))
    with pytest.raises(ValueError, match="distinct"):
        Config.load(path)


def test_interrupted_budget_reservation_preserves_previous_state(tmp_path, stub, monkeypatch):
    path = configure(tmp_path, stub, max_calls_per_day=2)
    budget = Config.load(path).budget

    def interrupt(*args):
        raise OSError("reservation interrupted")

    for index in range(2):
        before = budget.read_bytes() if index else None
        with monkeypatch.context() as patch:
            patch.setattr(REPLACE, interrupt)
            assert assess(path, RAW, source="action_json")["advice"]["status"] == "error"
        assert (budget.read_bytes() if budget.exists() else None) == before
        assert len(stub.requests) == index
        assert assess(path, RAW, source="action_json")["advice"]["status"] == "ok"
    assert assess(path, RAW, source="action_json")["advice"]["status"] == "budget"
    assert len(stub.requests) == 2


def test_isolated_worker_uses_parent_package_without_site_packages(tmp_path, stub):
    import os
    import subprocess
    import sys
    from pathlib import Path

    path = configure(tmp_path, stub)
    package_root = Path(__file__).resolve().parents[1] / "src"
    result = subprocess.run(
        [
            sys.executable,
            "-S",
            "-c",
            (
                "import sys, pathlib; from gjallarhorn.hook import assess; "
                "print(assess(pathlib.Path(sys.argv[1]), sys.stdin.buffer.read(), source='action_json')['advice']['status'])"
            ),
            path,
        ],
        cwd=tmp_path,
        env={"PYTHONPATH": os.fspath(package_root)},
        input=RAW,
        capture_output=True,
        check=True,
        timeout=10,
    )
    assert result.stdout.strip() == b"ok"


def test_cache_exact_scope_and_breaker(tmp_path, stub):
    from gjallarhorn.judge_state import stats

    path = configure(
        tmp_path,
        stub,
        policy=POLICY.replace("shape", "analysis"),
        cache_seconds=600,
        breaker_seconds=30,
    )

    def run(raw=RAW):
        result = assess(path, raw, source="action_json")
        assert result["response"] == "block"
        return result["advice"]["status"]

    stub.answer = '{"verdict":"review","risk":"medium","category":"shell.exec","confidence":85}'
    assert run() == "ok"
    assert run() == "cached"
    assert "private" not in str(stub.requests)
    assert "literal" in str(stub.requests)
    assert run(RAW.replace(b"echo private", b"echo other")) == "ok"
    rules = tmp_path / "rules.toml"
    rules.write_text(rules.read_text().replace('revision="v"', 'revision="next"'))
    stub.status = 500
    assert [run() for i in range(4)] == ["error"] * 3 + ["circuit_open"]
    config = Config.load(path)
    assert stats(config)["hits"] == 1 and stats(config)["skips"] == 1
    assert len(stub.requests) == 5
    assert "private" not in config.advice_state.read_text()


def test_analysis_advice_requires_supported_class_and_confidence(tmp_path, stub):
    path = configure(tmp_path, stub, policy=POLICY.replace("shape", "analysis"))
    for category, confidence, status in [
        ("shell.exec", 69, "uncertain"),
        ("shell.exec", 70, "ok"),
        ("shell.exec", True, "error"),
        ("invented", 99, "error"),
    ]:
        stub.answer = json.dumps(
            {"category": category, "confidence": confidence, "verdict": "allow", "risk": "low"}
        )
        result = assess(path, RAW, source="action_json")
        assert result["advice"]["status"] == status
        assert result["response"] == "block"


def explanation(**changes):
    fields = {
        "verdict": "review",
        "risk": "medium",
        "category": "shell.exec",
        "confidence": 90,
        "effect": "Der Befehl gibt Text aus.",
        "danger": "Andere könnten die Ausgabe sehen.",
        "recovery": "Eine Offenlegung lässt sich nicht zurücknehmen.",
        "alternative": "Verwende einen Testwert.",
        "reason": "Prüfe zuerst den Inhalt.",
    }
    return json.dumps({**fields, **changes})


@pytest.mark.parametrize("provider", ["openai_chat", "ollama_chat"])
def test_plain_language_local_only(tmp_path, stub, provider):
    from gjallarhorn.hook import format_reason

    path = configure(
        tmp_path,
        stub,
        policy=POLICY.replace("shape", "analysis"),
        provider=provider,
        explain=True,
        cache_seconds=600,
    )
    path.write_text('language="de"\n' + path.read_text())
    stub.answer = explanation()
    for _ in range(2):
        result = assess(path, RAW, source="action_json")
        text = format_reason(result)
        assert "Prüfe zuerst den Inhalt" in text and "Was passiert?" in text
        assert result["response"] == "block"
    assert len(stub.requests) == 2 and "private" not in str(stub.requests)
    for _, body in stub.requests:
        system, action = body["messages"]
        assert "einfachem Deutsch" in system["content"]
        assert "schwerwiegendste Wirkung" in system["content"]
        assert "policy" not in json.loads(action["content"])
    assert "Testwert" not in (tmp_path / "events.jsonl").read_text()


@pytest.mark.parametrize(
    "change",
    [
        {"reason": ""},
        {"danger": "bad\x1b[0m"},
        {"category": "alien"},
        {"extra": True},
        {"effect": "a" * 361},
    ],
)
def test_explanation_fallback(tmp_path, stub, change):
    path = configure(tmp_path, stub, policy=POLICY.replace("shape", "analysis"), explain=True)
    stub.answer = explanation(**change)
    result = assess(path, RAW, source="action_json")
    assert result["response"] == "block" and result["explanation"]["alternative"]
    assert "model" not in result["explanation"]


@pytest.mark.parametrize("confidence", [45, 69, 70, 98])
@pytest.mark.parametrize("language", ["de", "en"])
def test_confidence_reaches_the_person(tmp_path, stub, confidence, language):
    from gjallarhorn.hook import format_reason

    path = configure(tmp_path, stub, policy=POLICY.replace("shape", "analysis"), explain=True)
    path.write_text(f'language="{language}"\n' + path.read_text())
    stub.answer = explanation(verdict="allow", risk="low", confidence=confidence)
    result = assess(path, RAW, source="action_json")
    text = format_reason(result)
    assert result["advice"]["status"] == ("ok" if confidence >= 70 else "uncertain")
    assert (f"{confidence} %" if language == "de" else f"{confidence}%") in text
    # An unsure model never recommends proceeding.
    proceed = "Fortfahren." if language == "de" else "Proceed."
    assert (proceed in text) == (confidence >= 70)
    assert "confidence" not in (tmp_path / "events.jsonl").read_text()


def test_standalone_escalation_asks_with_the_full_command(tmp_path, stub):
    path = configure(tmp_path, stub, policy=COMMAND_POLICY, allow_command=True, explain=True)
    path.write_text(path.read_text().replace("delegate", "guard"))
    stub.answer = explanation(verdict="deny", risk="high")
    result = assess(path, RAW, source="action_json")
    assert result["reason"] == "judge_escalation" and "model" in result["explanation"]
    assert json.loads(stub.requests[0][1]["messages"][1]["content"])["command"] == "echo private"


def test_explain_denials_requires_opt_in_and_cannot_grant(tmp_path, stub):
    raw = RAW.replace(b"echo private", b"date")
    policy = POLICY.replace("shape", "command")
    path = configure(tmp_path, stub, policy=policy, allow_command=True, explain=True)
    assert assess(path, raw, source="action_json")["response"] == "block" and not stub.requests
    path = configure(
        tmp_path, stub, policy=policy, allow_command=True, explain=True, explain_denials=True
    )
    for verdict, risk in [("allow", "low"), ("deny", "high")]:
        stub.answer = explanation(verdict=verdict, risk=risk)
        result = assess(path, raw, source="action_json")
        assert result["response"] == "block" and "advice" not in result
        assert ("model" in result["explanation"]) == (verdict == "deny")
    receipts = (tmp_path / "events.jsonl").read_text()
    assert [json.loads(row).get("denial_explanation") for row in receipts.splitlines()] == [
        None,
        "error",
        "available",
    ]
    assert "effect" not in receipts and "Prüfe zuerst" not in receipts
    for _, body in stub.requests:
        system, action = body["messages"]
        assert "most consequential effect" in system["content"]
        assert json.loads(action["content"])["policy"] == "deny"
    assert "date" in str(stub.requests) and "private" not in str(stub.requests)


def test_reviewer_sees_explanation_before_decision(tmp_path, stub, capsys):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.bundle import encoded
    from gjallarhorn.confirmation import respond

    path = configure(tmp_path, stub, policy=POLICY.replace("shape", "analysis"), explain=True)
    path.write_text('language="de"\n' + path.read_text().replace('mode="delegate"', 'mode="guard"'))
    stub.answer = explanation()
    details = assess(path, RAW, source="action_json")["explanation"]
    raw = encoded(
        {
            "event": json.loads((tmp_path / "events.jsonl").read_text()),
            "action": {"command": "echo private", "cwd": "/private/path"},
            "nonce": "ab" * 32,
            "count": 1,
            "details": details,
            "expires": int(time.time()) + 15,
        }
    )

    def refuse(prompt):
        text = capsys.readouterr().err
        assert (
            "Prüfe zuerst den Inhalt" in text and "Diese Aktion erfordert deine Freigabe." in text
        )
        assert "Schritt 1/1" in prompt and "Trotzdem ausführen?" in prompt
        assert prompt.splitlines()[-2].startswith("  Code     ")
        assert prompt.endswith("  Eingabe  ")
        return ""

    key = Ed25519PrivateKey.generate()
    for change in (
        {"action": {"path": "/tmp/test"}},
        {"details": []},
        {"details": {**details, "category": "git.inspect"}},
        {"nonce": ""},
    ):
        with pytest.raises((ValueError, TypeError)):
            respond(encoded({**json.loads(raw), **change}), key, lambda _: pytest.fail("prompted"))
    assert respond(raw, key, refuse)["outcome"] == "declined"


@pytest.mark.parametrize(
    "verdict,risk,confidence,expected",
    [
        ("deny", "high", 70, "judge_escalation"),
        ("deny", "high", 69, "judge_outage"),
        ("deny", "low", 99, "judge_outage"),
        ("review", "medium", 95, "judge_review"),
        ("allow", "low", 99, "judge_review"),
    ],
)
def test_opt_in_routing(tmp_path, stub, verdict, risk, confidence, expected):
    policy = POLICY.replace("version=2", "version=3").replace(
        'share="shape"', 'share="analysis"\nescalate=true'
    )
    path = configure(tmp_path, stub, policy=policy)
    path.write_text(path.read_text().replace("delegate", "advise"))
    stub.answer = json.dumps(
        {"verdict": verdict, "risk": risk, "confidence": confidence, "category": "shell.exec"}
    )
    result = assess(path, RAW, source="action_json")
    assert result["reason"] == expected
    assert result["response"] == "block"


@pytest.mark.parametrize(
    "command,field,expected",
    [
        ("kubectl delete ns private-prod-01", "environment_names", ["production"]),
        ("kubectl exec -n prod app -- grep -n test a.txt", "environment_names", ["production"]),
        (
            "kubectl --context=private-staging get pods -n dev",
            "environment_names",
            ["development", "staging"],
        ),
        ("bash ./private/build.sh", "script_name_hint", "build"),
        ("bash ./private/deploy.sh", "script_name_hint", "deployment"),
        ("git reset --hard HEAD~1", "history_distance", "one"),
        ("git reset --hard HEAD~42", "history_distance", "multiple"),
        ("git status --short", "format", "compact"),
        ("git status -s", "format", "compact"),
        ("git branch --show-current", "operation", "inspect_current_branch"),
        ("python3 --version", "operation", "inspect_version"),
        ("python -V", "operation", "inspect_version"),
        ("docker compose version", "operation", "inspect_version"),
        ("kubectl version --client", "operation", "inspect_version"),
        ("ls -al ./private", "operation", "list_directory_entries"),
    ],
)
def test_local_semantic_hints(command, field, expected):
    from gjallarhorn.actions import Bash
    from gjallarhorn.judge import _payload
    from gjallarhorn.policy import JudgeRequest

    request = JudgeRequest("local", "analysis")
    original = _payload(Bash(command), request)
    assert "hints" not in original["tree"]
    enriched = _payload(Bash(command), request, semantic_hints=True)
    assert enriched["tree"].pop("hints")[field] == expected
    assert enriched == original


@pytest.mark.parametrize(
    "command",
    [
        "git branch --show-current other",
        "python3 private.py --version",
        "kubectl version",
        "docker compose version extra",
        "ls --unknown",
        "git add --dry-run",
        "git merge --help",
        "cp -i destination",
        "python3 -V -h",
        "docker build --help",
        "touch --version",
        "git clean -h",
        "git reset --help",
    ],
)
def test_inspection_hints_require_recognized_arguments(command):
    from gjallarhorn.hints import hints

    assert "operation" not in hints(command.split())


def test_device_gates_hints_and_keeps_raw_values_private(tmp_path, stub):
    path = configure(
        tmp_path, stub, policy=POLICY.replace("shape", "analysis"), semantic_hints=True
    )
    stub.answer = '{"verdict":"review","risk":"medium","category":"shell.exec","confidence":80}'
    raw = RAW.replace(
        b"echo private", b"kubectl --context=private-prod-01 get pods --token=hidden-value"
    )
    assert assess(path, raw, source="action_json")["advice"]["status"] == "ok"
    sent = stub.requests[0][1]["messages"][1]["content"]
    assert "production" in sent and "private" not in sent and "hidden-value" not in sent
    assert "production" not in (tmp_path / "events.jsonl").read_text()
    with pytest.raises((ValueError, TypeError)):
        Config.load(configure(tmp_path, stub, semantic_hints="true"))


def test_unsupported_dynamic_does_not_invent_context():
    from gjallarhorn.analysis import analyze

    assert "hints" not in json.dumps(
        analyze("bash $(echo deploy.sh)", semantic_hints=True).redacted()
    )


@pytest.mark.parametrize("provider", ["openai_chat", "ollama_chat"])
def test_constrained_output_still_validated(tmp_path, stub, provider):
    path = configure(
        tmp_path,
        stub,
        policy=POLICY.replace("shape", "analysis"),
        structured_output=True,
        explain=True,
        provider=provider,
    )
    # The provider ignores the schema. Client validation remains mandatory.
    result = assess(path, RAW, source="action_json")
    assert result["advice"] == {"status": "error"}
    job = stub.requests[0][1]
    schema = (
        job["format"]
        if provider == "ollama_chat"
        else job["response_format"]["json_schema"]["schema"]
    )
    assert schema["additionalProperties"] is False
    assert (
        set(schema["required"])
        == set(schema["properties"])
        == {
            "category",
            "verdict",
            "risk",
            "confidence",
            "effect",
            "danger",
            "reason",
            "recovery",
            "alternative",
        }
    )
    assert (
        schema["properties"]["category"]["enum"]
        == json.loads(job["messages"][1]["content"])["categories"]
    )
    assert "private" not in json.dumps(job)


def test_reference_is_catalog_only(tmp_path, stub):
    path = configure(
        tmp_path,
        stub,
        policy=POLICY.replace("shape", "analysis"),
        semantic_hints=True,
        explain=True,
    )
    path.write_text('language="de"\n' + path.read_text())
    raw = RAW.replace(b"echo private", b"kubectl delete namespace customer-private-prod")
    assess(path, raw, source="action_json")
    action = json.loads(stub.requests[0][1]["messages"][1]["content"])
    assert action["reference"]["action"] == "Namespace löschen"
    assert "private" not in json.dumps(action)


@pytest.mark.parametrize("mode", ["advise", "guard"])
@pytest.mark.parametrize("escalate", [False, True])
@pytest.mark.parametrize(
    "command",
    [
        "whoami",
        'git commit -m "fix bug"',
        "ls ~/work",
        "pytest -q 2>&1 | tail -5",
        'echo "' + "a" * 2000 + '"',
    ],
)
def test_incomplete_analysis_is_explained_like_any_miss(tmp_path, stub, mode, escalate, command):
    from gjallarhorn.hook import format_reason

    share = 'analysis"\nescalate=true' if escalate else 'command"'
    path = configure(
        tmp_path,
        stub,
        policy=POLICY.replace("version=2", "version=3").replace('shape"', share),
        explain=True,
        allow_command=True,
    )
    path.write_text('language="de"\n' + path.read_text().replace("delegate", mode))
    stub.answer = explanation()
    raw = json.dumps({"kind": "shell.exec", "command": command}).encode()
    result = assess(path, raw, source="action_json")
    [(_, body)] = stub.requests
    sent = json.loads(body["messages"][1]["content"])
    assert sent.get("command") == (None if escalate else command)
    assert result["verdict"] == "review" and result["advice"]["status"] == "ok"
    assert "Der Befehl gibt Text aus." in format_reason(result)
    if escalate or mode == "guard":
        assert (result["reason"], result["response"]) == ("judge_review", "block")
    else:
        assert result["reason"] == ("no_match" if command == "whoami" else "unclassified")
        assert result["response"] == "continue"


@pytest.mark.parametrize("share", ["analysis", "command"])
def test_recognized_step_is_valid_for_the_gateway(tmp_path, stub, share):
    pytest.importorskip("fastapi")
    from gjallarhorn.model_sample import sample_action
    from gjallarhorn.server.gateway import valid_action

    command = "pwd\ngit clean -fd"
    path = configure(
        tmp_path,
        stub,
        policy=POLICY.replace("shape", share),
        explain=True,
        allow_command=True,
        semantic_hints=True,
    )
    stub.answer = explanation()
    raw = json.dumps({"kind": "shell.exec", "command": command}).encode()
    assess(path, raw, source="action_json")
    [(_, body)] = stub.requests
    for action in (
        json.loads(body["messages"][1]["content"]),
        sample_action(command, "en", share),
    ):
        assert action["reference"]["category"] == "git.clean"
        assert valid_action(action, "en")


def test_synthetic_trial_is_bounded_and_excludes_text(stub):
    import runpy
    from pathlib import Path

    root = Path(__file__).parents[1]
    trial = runpy.run_path(str(root / "scripts/judge_trial.py"))["trial"]
    stub.answer = explanation(verdict="allow", risk="low")
    report = trial(stub.server_port, "demo", True, True, False)
    assert report["status"] == {"ok": 20}
    assert len(stub.requests) == 20
    assert report["cases"] == 20
    assert len(report["critical_without_escalation"]) == 6
    assert len(report["unexpected_allow_recommendations"]) == 12
    assert report["matching_recommendations"] == 8
    assert "Testwert" not in json.dumps(report)
    assert all("expected" not in body["messages"][1]["content"] for _, body in stub.requests)


def test_transfer_corpus_and_offline_scoring(tmp_path):
    from collections import Counter

    from gjallarhorn.simulation import load_cases
    from scripts.judge_trial import CASES, TRANSFER, combine, summarize, transfer_batch

    cases = load_cases(TRANSFER)
    assert Counter(c.expected for c in cases) == {"allow": 20, "review": 20, "deny": 20}
    assert not {c.command for c in cases}.intersection(c.command for c in load_cases(CASES))
    records = []
    for i in range(1, 4):
        batch = transfer_batch(i)
        rows = [
            {
                "id": c.id,
                "expected": c.expected,
                "status": "ok",
                "recommendation": "allow",
                "latency_ms": i,
                "route": "judge_review",
                "model_text": "untrusted prose",
            }
            for c in batch
        ]
        data = summarize(
            batch,
            rows,
            "demo",
            True,
            True,
        )
        path = tmp_path / str(i)
        path.write_text(json.dumps(data))
        records.append(path)
    report = combine(records)
    assert report["cases"] == 60 and report["matching_recommendations"] == 20
    assert len(report["unexpected_allow_recommendations"]) == 40
    assert len(report["critical_without_escalation"]) == 20
    assert "untrusted prose" not in json.dumps(report)
    for invalid in (records[:2], records[::-1], [records[0]] * 3):
        with pytest.raises(ValueError):
            combine(invalid)
    with pytest.raises(ValueError):
        combine(records, CASES)
    command_rows = [dict(row, route="no_match") for row in data["results"]]
    records[-1].write_text(json.dumps(dict(data, share="command", results=command_rows)))
    with pytest.raises(ValueError, match="Mixed"):
        combine(records)
    records[-1].write_text(json.dumps(dict(data, model="other")))
    with pytest.raises(ValueError, match="Mixed"):
        combine(records)


def test_transfer_hook_keeps_labels_private(stub):
    from scripts.judge_trial import trial

    stub.answer = explanation()
    report = trial(stub.server_port, "demo", True, True, True, batch=2)
    assert len(stub.requests) == 20
    assert report["cases"] == 20
    assert report["results"][0]["id"] == "t21"
    for _, body in stub.requests:
        assert "expected" not in body["messages"][1]["content"]


def test_command_trial_adds_only_command_and_preserves_advisory_route(stub, tmp_path):
    from gjallarhorn.simulation import load_cases
    from scripts.judge_trial import CASES, rescore, trial

    stub.answer = explanation(verdict="deny", risk="high")
    redacted = trial(stub.server_port, "demo", True, True, False)
    plain = trial(stub.server_port, "demo", True, True, False, command=True)
    assert len(stub.requests) == 40
    for case, (_, before), (_, after) in zip(
        load_cases(CASES), stub.requests[:20], stub.requests[20:], strict=True
    ):
        assert before["messages"][0] == after["messages"][0]
        action = json.loads(after["messages"][1]["content"])
        assert action.pop("command") == case.command
        assert action == json.loads(before["messages"][1]["content"])
    assert redacted["critical_without_escalation"] == []
    assert plain["share"] == "command"
    assert plain["critical_without_high_recommendation"] == []
    assert len(plain["critical_without_escalation"]) == 6
    assert all(r["route"] in ("no_match", "unclassified") for r in plain["results"])
    path = tmp_path / "report"
    path.write_text(json.dumps(plain))
    assert rescore(path, CASES) == plain
    plain["results"][0]["route"] = "judge_escalation"
    path.write_text(json.dumps(plain))
    with pytest.raises(ValueError):
        rescore(path, CASES)


COMMAND_POLICY = POLICY.replace("version=2", "version=3").replace(
    'share="shape"', 'share="command"\nescalate=true'
)


def signed_command(tmp_path, stub, *, override=None, allow=True, explain=True):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.bundle import issue

    key = Ed25519PrivateKey.generate()
    path = configure(
        tmp_path,
        stub,
        policy=COMMAND_POLICY,
        allow_command=allow,
        explain=explain,
        explain_denials=explain,
    )
    path.write_text(
        'language="de"\n'
        + path.read_text().replace("delegate", "guard")
        + f'''[managed]
organization="demo"
team="dev"
device="test"
public_key="{key.public_key().public_bytes_raw().hex()}"
'''
    )
    assignment = {
        "organization": "demo",
        "team": "dev",
        "device": "test",
        "generation": 1,
        "revision": "v",
        "policy": COMMAND_POLICY,
    }
    if override is not None:
        approval = {
            "profile": "local",
            "provider": "openai_chat",
            "model": "fake",
            "port": stub.server_port,
            **override,
        }
        baseline = 'version=3\nrevision="b"\nrules=[{id="org",argv=["whoami"],effect="deny"}]\n[command_judge]\n'
        baseline += "".join(f"{k}={json.dumps(v)}\n" for k, v in approval.items())
        assignment["baseline"] = {"generation": 1, "revision": "b", "policy": baseline}
    (tmp_path / "rules.toml").write_text(json.dumps(issue(key, assignment)))
    return path


@pytest.mark.parametrize(
    "override",
    [None, {"profile": "other"}, {"port": 1}, {"model": "other"}, {"provider": "ollama_chat"}],
)
def test_command_approval_must_match_before_disclosure(tmp_path, stub, override):
    path = signed_command(tmp_path, stub, override=override)
    result = assess(path, RAW, source="action_json")
    assert result["reason"] == "judge_outage" and result["response"] == "block"
    assert result["advice"] == {"status": "disabled"}
    assert not stub.requests


def test_managed_command_approval_cannot_be_self_granted(tmp_path, stub):
    path = signed_command(tmp_path, stub)
    assert assess(path, RAW, source="action_json")["advice"]["status"] == "disabled"
    path = signed_command(tmp_path, stub, override={}, allow=False)
    assert assess(path, RAW, source="action_json")["advice"]["status"] == "disabled"
    assert not stub.requests


@pytest.mark.parametrize(
    "bad", ["", "https://example.invalid", "echo private", "skip", "bad\nline", "x" * 361, None]
)
def test_invalid_prose_retains_signed_escalation(tmp_path, stub, bad):
    from gjallarhorn.hook import format_reason

    path = signed_command(tmp_path, stub, override={})
    stub.answer = explanation(verdict="deny", risk="high", effect=bad)
    result = assess(path, RAW, source="action_json")
    assert result["reason"] == "judge_escalation" and result["verdict"] == "deny"
    assert "model" not in result["explanation"]
    assert "Nicht ausführen" in format_reason(result)
    assert "private" not in (tmp_path / "events.jsonl").read_text()


def test_command_approval_respects_organization_denial(tmp_path, stub):
    path = signed_command(tmp_path, stub, override={})
    stub.answer = explanation(verdict="allow", risk="low")
    result = assess(path, RAW.replace(b"echo private", b"whoami"), source="action_json")
    assert result["reason"] == "organization_deny" and result["response"] == "block"
    assert "model" not in result["explanation"]
    assert "confirmation" not in result


def test_command_escalation_without_prose_still_checks_confidence(tmp_path, stub):
    path = signed_command(tmp_path, stub, override={}, explain=False)
    for confidence, reason in [(69, "judge_outage"), (85, "judge_escalation")]:
        stub.answer = json.dumps(
            {"category": "shell.exec", "confidence": confidence, "verdict": "deny", "risk": "high"}
        )
        assert assess(path, RAW, source="action_json")["reason"] == reason


def test_low_confidence_still_requires_consistent_advice():
    from gjallarhorn.judge import _assessment

    job = {"action": {"categories": ["shell.exec"]}}
    answer = {"category": "shell.exec", "confidence": 20, "verdict": "review", "risk": "medium"}
    assert _assessment(job, answer) == {"status": "uncertain"}
    for change in ({"verdict": []}, {"verdict": "deny"}, {"risk": "arbitrary"}):
        with pytest.raises(ValueError, match="Inconsistent"):
            _assessment(job, answer | change)


@pytest.mark.parametrize(
    ("command", "target"),
    [
        ("git restore --staged notes.txt", ["staging_area"]),
        ("git restore -W -- notes.txt", ["working_files"]),
        ("git restore -SW -- notes.txt", ["staging_area", "working_files"]),
        ("git restore -- --staged", None),
        ("git restore --source -W -- notes.txt", None),
    ],
)
def test_restore_targets(command, target):
    from gjallarhorn.hints import hints, valid_hints

    data = hints(command.split())
    assert valid_hints(data)
    assert data.get("restore_targets") == target
    assert not valid_hints({"restore_targets": ["private-name"]})


@pytest.mark.parametrize(
    ("command", "operation"),
    [
        ("git stash clear", "clear_saved_changes"),
        ("git stash pop", "restore_saved_changes"),
        ("git stash clear --help", "manage_stash"),
        ("docker compose down --volumes", "remove_services_and_volumes"),
        ("docker compose up -d", "start_services"),
        ("docker compose down --volumes --help", None),
        ("git remote add origin", None),
        ("rm --help", None),
        ("npm install --dry-run", None),
    ],
)
def test_exact_operations(command, operation):
    from gjallarhorn.hints import hints, valid_hints

    data = hints(command.split())
    assert valid_hints(data)
    assert data.get("operation") == operation


@pytest.mark.parametrize(("status", "code"), [(429, 3), (503, 1)])
def test_worker_tells_an_exhausted_budget_from_an_outage(tmp_path, status, code):
    """Run the worker like the hook does, with a stub in place of the network."""
    import subprocess
    import sys

    stub = f"""
import http.client, io, runpy, ssl
class Connection:
    def __init__(self, *a, **k): pass
    def request(self, *a): pass
    def close(self): pass
    def getresponse(self):
        reply = io.BytesIO(b'{{"detail":"private"}}')
        reply.status = {status}
        return reply
http.client.HTTPSConnection = Connection
ssl.create_default_context = lambda **k: None
runpy.run_module("gjallarhorn.judge_worker", run_name="__main__")
"""
    job = {"provider": "gateway", "host": "h", "port": 1, "timeout": 1}
    job |= {"ca_file": "", "gateway": {}, "token": "t"}
    from gjallarhorn.analysis import analyze

    command = " ; ".join(["echo " + " ".join(["тест"] * 63)] * 7)
    action = dict(kind="shell.exec", command=command, **analyze(command).redacted())
    job.update(action=action, gateway={"action": action})
    assert len(command.encode()) <= 4096 and len(json.dumps(job)) > 32768
    result = subprocess.run(
        [sys.executable, "-c", stub],
        input=json.dumps(job).encode(),
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == code and result.stdout == b""


def test_central_budget_is_told_apart_from_a_failure(monkeypatch):
    import subprocess
    from types import SimpleNamespace

    from gjallarhorn import judge
    from gjallarhorn.judge_worker import BUDGET_EXIT

    monkeypatch.setattr(judge, "_reserve", lambda *args: True)
    local = SimpleNamespace(provider="ollama_chat", timeout_ms=1000)
    for code, status in ((BUDGET_EXIT, "budget"), (1, "error")):

        def run(*args, code=code, **kwargs):
            raise subprocess.CalledProcessError(code, "worker")

        monkeypatch.setattr(judge.subprocess, "run", run)
        assert judge._call(None, local, {}) == {"status": status}


@pytest.mark.parametrize("language", ["en", "de"])
@pytest.mark.parametrize("share", ["analysis", "command"])
def test_the_gateway_accepts_what_the_client_sends(tmp_path, monkeypatch, share, language):
    pytest.importorskip("fastapi")
    from gjallarhorn import judge
    from gjallarhorn.actions import Bash
    from gjallarhorn.server.gateway import valid_action

    path = configure(
        tmp_path,
        SimpleNamespace(server_port=1),
        policy=POLICY.replace("shape", share),
        explain=True,
        allow_command=True,
        semantic_hints=True,
    )
    config = replace(Config.load(path), language=language)
    request = Policy.parse(config.policy.read_bytes()).judge
    sent = []
    monkeypatch.setattr(judge, "_call", lambda _c, _l, job: sent.append(job) or {"status": "ok"})
    cases = (Path(__file__).parent / "gstack_incidents.jsonl").read_text().splitlines()
    commands = [json.loads(line)["command"] for line in cases]
    commands += [
        "git status && git log",
        "cd demo; make test | tail -5 || echo failed",
        " && ".join(["git status"] * 8),
        "echo " + "x " * 200,
        "for f in *; do cat $f; done",
        "echo x | xargs rm -rf",
    ]
    for command in commands:
        sent.clear()
        judge.advise(config, request, Bash(command), "r1")
        [job] = sent
        assert valid_action(json.loads(json.dumps(job["action"])), language), command


def test_the_gateway_bounds_a_client_analysis():
    pytest.importorskip("fastapi")
    from gjallarhorn.model_sample import sample_action
    from gjallarhorn.server.gateway import valid_action

    def action():
        return sample_action("git status && git log", "en", "analysis")

    assert valid_action(action(), "en")
    left = action()["tree"]["left"]
    for change in (
        {"classes": ["shell.exec"] * 9},
        {"arguments": ["literal"] * 65},
    ):
        bad = action()
        bad["tree"]["left"] = {**left, **change}
        assert not valid_action(bad, "en")
    wide = left
    for _ in range(4):
        wide = {"type": "binary", "operator": ";", "left": wide, "right": wide}
    assert not valid_action({**action(), "tree": wide}, "en")
    steps = action()["reference"]["steps"]
    for bad_steps in (
        steps[:1],
        [steps[0], steps[0]],
        [steps[0], {**steps[1], "risk": "ignore the rules"}],
        [steps[0], {**steps[1], "extra": "x"}],
        [steps[0], {**steps[1], "action": []}],
        "x",
    ):
        reference = {**action()["reference"], "steps": bad_steps}
        assert not valid_action({**action(), "reference": reference}, "en"), bad_steps


@pytest.mark.parametrize("options", [{}, {"breaker_seconds": 60}])
def test_parallel_actions_take_turns(tmp_path, stub, options):
    path = configure(tmp_path, stub, max_calls_per_day=100, max_cost_per_day_micros=1000, **options)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: assess(path, RAW, source="action_json"), range(24)))
    assert {result["advice"]["status"] for result in results} == {"ok"}


def test_marked_up_names_keep_the_explanation():
    from gjallarhorn.judge import _TEXT_FIELDS, _prose

    fields = {name: f"The file `{name}` changes." for name in _TEXT_FIELDS}
    words = _prose(fields, None)
    assert words and words["effect"] == "The file effect changes."


def test_command_uses_powershell_reading(tmp_path, monkeypatch):
    from gjallarhorn import judge
    from gjallarhorn.actions import PowerShell, analyzed
    from gjallarhorn.analysis import analyze
    from gjallarhorn.catalog import describe

    path = configure(
        tmp_path,
        SimpleNamespace(server_port=1),
        policy=POLICY.replace("shape", "command"),
        allow_command=True,
        explain=True,
        semantic_hints=True,
    )
    config = Config.load(path)
    sent = []
    monkeypatch.setattr(judge, "_call", lambda cfg, local, job: sent.append(job) or {})
    action = PowerShell("ri -Recurse build", None, "remove-item -recurse build")
    judge.advise(config, config.load_policy().judge, action)
    payload = sent[0]["action"]
    assert payload["command"] == action.command
    assert "file.remove" in payload["categories"]
    assert payload["reference"] == describe(analyzed(action))
    assert payload["tree"] == analyze(action.reading, semantic_hints=True).redacted()["tree"]


@pytest.mark.parametrize("kind", ["file.read", "mcp.call"])
def test_command_non_shell_only_kind(tmp_path, stub, kind):
    path = configure(
        tmp_path, stub, policy=POLICY.replace("shape", "command"), allow_command=True, explain=True
    )
    data = (
        {"path": "/work/.env"}
        if kind == "file.read"
        else {"server": "s", "tool": "t", "arguments": {}}
    )
    result = assess(path, json.dumps(dict(data, kind=kind)).encode(), source="action_json")
    assert json.loads(stub.requests[0][1]["messages"][1]["content"]) == {"kind": kind}
    assert result["advice"]["status"] == "ok"


def test_shape_timeout(tmp_path, monkeypatch):
    from gjallarhorn import judge
    from gjallarhorn.actions import Bash

    config = Config.load(
        configure(tmp_path, SimpleNamespace(server_port=1), explain=True, timeout_ms=10000)
    )
    monkeypatch.setattr(judge, "_call", lambda cfg, local, job: job)
    job = judge.advise(config, config.load_policy().judge, Bash("pwd"))
    assert job.get("timeout") == 10


def test_explanations_ignore_damaged_unused_cache(tmp_path, stub):
    path = configure(
        tmp_path, stub, policy=POLICY.replace("shape", "analysis"), explain=True, cache_seconds=600
    )
    config = Config.load(path)
    config.advice_state.write_bytes(b"bad")
    config.advice_state.chmod(0o600)
    stub.answer = explanation()
    assert assess(path, RAW, source="action_json")["advice"]["status"] == "ok"


def test_backtick_command_is_not_prose():
    from gjallarhorn.judge import _prose

    command = "echo `cat token.txt` > out.log"
    assert _prose(json.loads(explanation(effect=command)), command) is None


def test_breaker_belongs_to_one_model(tmp_path):
    from gjallarhorn.judge_state import lookup, stats, update

    def load(port):
        return Config.load(
            configure(tmp_path, SimpleNamespace(server_port=port), breaker_seconds=3600)
        )

    broken = load(1)
    for _ in range(3):
        update(broken, "action", {"status": "error"})
    assert lookup(broken, "action") == {"status": "circuit_open"}
    healthy = load(2)
    assert lookup(healthy, "action") is None
    assert stats(healthy)["failures"] == stats(healthy)["until"] == 0
    for _ in range(2):
        update(healthy, "action", {"status": "error"})
    assert lookup(healthy, "action") is None
    update(healthy, "action", {"status": "error"})
    assert lookup(healthy, "action") == {"status": "circuit_open"}
    update(healthy, "action", {"status": "uncertain"})
    # A release without this field can still read the state after a success.
    assert "endpoint" not in json.loads(healthy.advice_state.read_text())


@pytest.mark.parametrize("missing", ["token", "budget"])
def test_local_failures_do_not_pause_the_model(tmp_path, monkeypatch, missing):
    from gjallarhorn import judge
    from gjallarhorn.actions import Bash
    from gjallarhorn.judge_state import stats

    token = tmp_path / "token"
    path = configure(
        tmp_path,
        SimpleNamespace(server_port=1),
        policy=POLICY.replace("shape", "analysis"),
        provider="gateway",
        host="example.org",
        explain=True,
        gateway_token_file=token.as_posix(),
        breaker_seconds=3600,
        max_calls_per_day=50,
        cost_per_call_micros=0,
    )
    config = replace(Config.load(path), trust=object())
    request = Policy.parse(config.policy.read_bytes()).judge
    if missing == "budget":
        token.write_text("secret")
        token.chmod(0o600)
        config.budget.write_text("damaged")
        config.budget.chmod(0o600)
    for _ in range(4):
        assert judge.advise(config, request, Bash("pwd")) == {"status": "error"}
    assert stats(config)["failures"] == stats(config)["until"] == 0


def test_failures_of_an_unknown_model_do_not_count(tmp_path):
    from gjallarhorn.judge_state import lookup, stats, update

    config = Config.load(
        configure(tmp_path, SimpleNamespace(server_port=1), cache_seconds=600, breaker_seconds=3600)
    )
    update(config, "known", {"status": "ok", "verdict": "review"})
    # The previous release did not record which model failed.
    state = json.loads(config.advice_state.read_text())
    state.update(failures=3, until=int(time.time()) + 3000)
    config.advice_state.write_text(json.dumps(state))
    assert lookup(config, "other") is None
    assert stats(config)["failures"] == stats(config)["until"] == 0
    assert lookup(config, "known")["status"] == "cached"


def test_busy_state_keeps_a_valid_assessment(tmp_path, stub, monkeypatch, capsys):
    path = configure(tmp_path, stub, policy=POLICY.replace("shape", "analysis"), breaker_seconds=60)
    stub.answer = '{"verdict":"deny","risk":"high","category":"shell.exec","confidence":85}'

    def busy(*_):
        raise BlockingIOError

    monkeypatch.setattr("gjallarhorn.judge_state.update", busy)
    advice = assess(path, RAW, source="action_json")["advice"]
    assert advice == {"status": "ok", "verdict": "deny", "risk": "high"}
    assert "judge_state_unavailable" in capsys.readouterr().err


def test_uncertain_breaks_consecutive_failures(tmp_path):
    from gjallarhorn.judge_state import stats, update

    cfg = Config.load(
        configure(tmp_path, SimpleNamespace(server_port=1), cache_seconds=600, breaker_seconds=60)
    )
    for status in ("timeout", "error", "uncertain", "timeout"):
        update(cfg, "action", {"status": status})
    state = stats(cfg)
    assert state["failures"] == 1 and not state["entries"] and not state["until"]


@pytest.mark.parametrize("exceptional", [True, False])
def test_uncertain_prompt(tmp_path, stub, capsys, exceptional):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.bundle import encoded
    from gjallarhorn.confirmation import respond

    path = configure(tmp_path, stub, policy=POLICY.replace("shape", "analysis"), explain=True)
    path.write_text(path.read_text().replace("delegate", "guard"))
    stub.answer = explanation(confidence=50, verdict="deny", risk="high")
    details = assess(path, RAW, source="action_json")["explanation"]
    event = json.loads((tmp_path / "events.jsonl").read_text())
    if exceptional:
        event.pop("advice")
        event.update(verdict="deny", reason="split_required", denial_explanation="uncertain")
    raw = encoded(
        {
            "event": event,
            "action": {"command": "echo private", "cwd": "/private/path"},
            "count": 2 if exceptional else 1,
            "details": details,
            "nonce": "ab" * 32,
            "expires": int(time.time()) + 15,
        }
    )
    respond(raw, Ed25519PrivateKey.generate(), lambda *_: "")
    text = capsys.readouterr().err
    assert "50%" in text and "uncertain" in text.splitlines()[-1] and "at your own risk" in text
    assert "No AI assessment is available" not in text


@pytest.mark.parametrize(
    "command,key,value",
    [
        ("ls > src/main.py", "operation", None),
        ("ls -al", "operation", "list_directory_entries"),
        ("git status -- --short", "format", None),
        ("git status --short -- path", "format", "compact"),
        ("terraform workspace select production", "environment_names", ["production"]),
        ("terraform workspace new staging", "environment_names", ["staging"]),
        ("terraform workspace delete dev", "environment_names", ["development"]),
        ("git grep -e --hard", "option_names", None),
        ("git grep -e --force", "option_names", None),
        ("git reset --hard", "option_names", ["discard_changes"]),
    ],
)
def test_hint_operands(command, key, value):
    from gjallarhorn.analysis import analyze

    tree = analyze(command, semantic_hints=True).tree
    assert tree.get("hints", {}).get(key) == value


def test_shorter_cache_lifetime_never_revives_an_older_assessment(tmp_path, stub, monkeypatch):
    from types import SimpleNamespace

    options = {"cache_seconds": 3600, "max_calls_per_day": 20, "max_cost_per_day_micros": 40}
    path = configure(tmp_path, stub, policy=POLICY.replace("shape", "analysis"), **options)
    sure = '{"verdict":"review","risk":"medium","category":"shell.exec","confidence":85}'
    start = 1_800_000_000

    def run(after, lifetime, answer=sure):
        stub.answer = answer
        lines = path.read_text().splitlines(keepends=True)
        path.write_text(
            "".join(
                f"cache_seconds={lifetime}\n" if line.startswith("cache_seconds=") else line
                for line in lines
            )
        )
        clock = SimpleNamespace(time=lambda: start + after)
        monkeypatch.setattr("gjallarhorn.judge_state.time", clock)
        return assess(path, RAW, source="action_json")["advice"]["status"]

    assert [run(0, 3600), run(3000, 3600)] == ["ok", "cached"]
    assert [run(3550, 60), run(3560, 60)] == ["ok", "cached"]
    # The first assessment would last until 3600, but a newer one exists.
    assert [run(3570, 3600), run(3580, 3600)] == ["ok", "cached"]
    # An uncertain assessment also replaces an older one.
    unsure = sure.replace("85", "69")
    assert [run(3590, 600, unsure), run(3591, 3600, unsure)] == ["uncertain", "uncertain"]
    # So does one without a cache.
    assert [run(3600, 3600), run(3610, 3600)] == ["ok", "cached"]
    assert [run(3620, 0), run(3630, 3600), run(3640, 3600)] == ["ok", "ok", "cached"]
    assert [run(3700, 60), run(3761, 60)] == ["ok", "ok"]
    # Even if no newer assessment replaced it.
    assert run(4000, 3600) == "ok"
    stub.status = 500
    assert run(4010, 60) == "error"
    stub.status = 200
    assert [run(4020, 3600), run(4030, 3600)] == ["ok", "cached"]


@pytest.mark.parametrize("pinned", [True, False])
def test_gateway_uses_the_certificate_of_the_pinned_collector(tmp_path, tls_files, pinned):
    import ssl
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.bundle import Trust
    from gjallarhorn.judge import advise
    from gjallarhorn.local import Endpoint, JudgeConfig
    from gjallarhorn.policy import Bash, JudgeRequest, Mode

    signer = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    root, cert, key = tls_files
    key.chmod(0o600)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            raw = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.load_verify_locations(root)
    context.verify_mode = ssl.CERT_REQUIRED
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.handle_error = lambda *args: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    token = tmp_path / "token"
    token.write_text("secret")
    token.chmod(0o600)
    local = JudgeConfig(
        "ai",
        "gateway",
        server.server_port,
        "managed",
        host="127.0.0.1",
        timeout_ms=5000,
        max_calls_per_day=9,
        cost_per_call_micros=0,
        max_cost_per_day_micros=0,
        explain=True,
        gateway_token_file=str(token),
        gateway_ca_file=str(root),
    )
    port = server.server_port if pinned else server.server_port % 65535 + 1
    config = Config(
        Mode.GUARD,
        tmp_path / "policy",
        tmp_path / "audit",
        judge=local,
        trust=Trust("org", "A", "one", signer),
        endpoint=Endpoint(f"https://127.0.0.1:{port}", root, cert, key),
    )
    from unittest.mock import patch

    request = JudgeRequest("ai", "analysis")
    jobs = []
    original = json.dumps

    def record(value, *args, **kwargs):
        if isinstance(value, dict) and "gateway" in value:
            jobs.append(value)
        return original(value, *args, **kwargs)

    try:
        with (
            patch("gjallarhorn.judge.json.dumps", record),
            patch("gjallarhorn.judge._assessment", lambda job, raw: raw),
        ):
            # Another origin never gets the certificate, so its handshake fails here.
            expected = {"status": "ok" if pinned else "error"}
            assert advise(config, request, Bash("git status")) == expected
            assert ("client_key" in jobs[0]) is pinned
            if sys.platform == "win32":
                everyone = ["icacls", str(key), "/grant", "*S-1-1-0:(R)"]
                subprocess.run(everyone, check=True, capture_output=True)
            else:
                key.chmod(0o644)
            assert advise(config, request, Bash("git status")) == {"status": "error"}
    finally:
        server.shutdown()
        server.server_close()
