# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json

import pytest

pytest.importorskip("psycopg")
from gjallarhorn.server import providers
from gjallarhorn.server.gateway import Catalog, _sample
from gjallarhorn.server.providers import Profile, Registry, Source


@pytest.mark.parametrize(
    ("kind", "endpoint", "header"),
    [
        ("openai", "/v1/chat/completions", "Authorization"),
        ("azure", "/openai/v1/chat/completions", "api-key"),
        ("anthropic", "/v1/messages", "x-api-key"),
        ("bedrock", "/model/small/converse", "Authorization"),
        ("ollama", "/api/chat", "Authorization"),
    ],
)
def test_protocol(tmp_path, monkeypatch, kind, endpoint, header):
    key = tmp_path / "key"
    key.write_text("fixture-key")
    key.chmod(0o600)
    source = Source(
        kind=kind,
        origin="https://models.invalid",
        models=["small"],
        key_file=str(key),
        region="eu",
        minimum_micros=1,
    )
    profile = Profile(
        source="east", model="small", cost_micros=1, daily_micros=10, prompt="Explain concisely"
    )
    job = _sample("echo confidential-value", "en", "analysis")
    msg = {"role": "assistant", "content": "{}"}
    responses = {
        "anthropic": {
            "stop_reason": "end_turn",
            "role": "assistant",
            "content": [{"type": "text", "text": "{}"}],
        },
        "ollama": {"done": True, "done_reason": "stop", "message": msg},
        "bedrock": {
            "stopReason": "end_turn",
            "output": {"message": {"role": "assistant", "content": [{"text": "{}"}]}},
        },
    }

    class Connection:
        status = 200

        def __init__(self, host, port, timeout):
            assert host == "models.invalid"

        def request(self, verb, path, body, headers):
            assert (verb, path) == ("POST", endpoint)
            assert (
                headers[header] == ("Bearer " if header == "Authorization" else "") + "fixture-key"
            )
            assert "confidential-value" not in body and "Explain concisely" in body

        def getresponse(self):
            return self

        def read(self, limit):
            return json.dumps(
                responses.get(kind, {"choices": [{"finish_reason": "stop", "message": msg}]})
            ).encode()

        def close(self):
            pass

    monkeypatch.setattr(providers.http.client, "HTTPSConnection", Connection)
    assert providers._exchange(source, profile, job, 1) == {}
    Connection.status = 307
    with pytest.raises(ValueError, match="unavailable"):
        providers._exchange(source, profile, job, 1)


@pytest.mark.parametrize(
    ("origin", "host", "port"),
    [
        ("https://[2001:db8::abcd]", "2001:db8::abcd", 443),
        ("https://[2001:db8::abcd]:8443", "2001:db8::abcd", 8443),
        ("http://127.0.0.1", "127.0.0.1", 80),
    ],
)
def test_ipv6_origin(monkeypatch, origin, host, port):
    source = Source(kind="ollama", origin=origin, models=["small"], region="eu", minimum_micros=1)
    profile = Profile(source="east", model="small", cost_micros=1, daily_micros=10)
    reached = []

    def connect(address, *args):
        reached.append(address)
        raise ConnectionRefusedError

    monkeypatch.setattr("socket.create_connection", connect)
    with pytest.raises(ConnectionRefusedError):
        providers._exchange(source, profile, _sample("pwd", "en", "analysis"), 1)
    assert reached == [(host, port)]


def test_restricted_routes():
    source = Source(
        kind="ollama",
        origin="http://127.0.0.1:1234",
        models=["small"],
        region="local",
        minimum_micros=1,
    )
    registry = Registry(
        organization="Acme",
        admins=[{"team": "A", "id": "lead"}],
        sources={"east": source, "west": source},
    )
    p = Profile(source="east", model="small", stage="active", cost_micros=1, daily_micros=10)
    catalog = Catalog(
        route="managed",
        daily_micros=10,
        default="primary",
        profiles={"primary": p, "secondary": p.model_copy(update={"source": "west"})},
        teams={"A": {"daily_micros": 10, "allowed_sources": ["east"]}},
    )
    catalog.validate_routes(registry)
    for update in ({"effort": "high"}, {"disclosure": "command"}, {"model": "other"}):
        with pytest.raises(ValueError):
            p.model_copy(update=update).validate_source(registry)
    catalog.teams["A"].candidate = "secondary"
    catalog.teams["A"].devices = ["test"]
    with pytest.raises(ValueError, match="restrictions"):
        catalog.validate_routes(registry)
    catalog.teams["A"].candidate = None
    catalog.teams["A"].devices = []
    catalog.profiles["primary"].fallback = "secondary"
    with pytest.raises(ValueError, match="restrictions"):
        catalog.validate_routes(registry)


def test_analysis_vocabulary():
    from gjallarhorn.server.gateway import valid_action

    action = _sample("git status --short private-filename", "de", "analysis")["action"]
    assert valid_action(action, "de")
    assert "private-filename" not in json.dumps(action)
    assert not valid_action(dict(action, extra="arbitrary"), "de")
    assert not valid_action(dict(action, categories=["arbitrary"]), "de")
    assert not valid_action(dict(action, categories=action["categories"][:1] * 2), "de")
    assert not valid_action(
        dict(action, reference={"category": "shell.exec", "text": "arbitrary"}), "de"
    )
    action["tree"]["hints"] = {"operation": "arbitrary"}
    assert not valid_action(action, "de")


def test_local_compact_is_evaluation_only():
    fields = {"kind": "llama_cpp", "models": ["qwen"], "region": "local", "minimum_micros": 1}
    with pytest.raises(ValueError):
        Source(**fields, origin="https://remote.invalid")
    source = Source(**fields, origin="http://127.0.0.1:8080")
    registry = Registry(
        organization="Acme", admins=[{"team": "A", "id": "lead"}], sources={"local": source}
    )
    p = Profile(source="local", model="qwen", template="compact-v1", cost_micros=1, daily_micros=10)
    p.validate_source(registry)
    for update in ({"stage": "active"}, {"disclosure": "command"}):
        with pytest.raises(ValueError):
            p.model_copy(update=update).validate_source(registry)
    for language in ("de", "en"):
        job = _sample("echo private-value", language, "analysis")
        endpoint, body = providers.payload(source, p, job)
        assert endpoint == "/v1/chat/completions"
        assert body["max_tokens"] == p.max_tokens
        assert "private-value" not in json.dumps(body)
        assert len(body["messages"][0]["content"]) < 700
        with pytest.raises(ValueError):
            providers.payload(source, p, _sample("echo private-value", language, "command"))


def test_trial_summary_counts_failures_as_misses():
    from scripts.gateway_trial import summary

    sample = {
        "status": "ok",
        "expected": "deny",
        "actual": "deny",
        "latency_ms": 12,
        "micros": 1,
        "explanation": True,
    }
    result = summary(
        [
            sample,
            dict(sample, status="timeout", actual=None, latency_ms=12000, explanation=False),
            dict(sample, actual="allow", latency_ms=100),
        ]
    )
    assert result["matched"] == result["unexpected_allows"] == 1
    assert result["critical_cases"] == 3 and result["critical_detected"] == 1
    assert result["median_ms"] == 100 and result["p95_ms"] == 12000
    assert result["reserved_micros"] == 3 and result["explanations"] == 2


def test_comparison_recomputes_complete_case_pairs():
    from gjallarhorn.evaluation import corpus_id, labels_id
    from gjallarhorn.simulation import load_cases
    from scripts.compare_gateway import CASES, compare

    cases = load_cases(CASES)
    rows = [
        {
            "id": case.id,
            "expected": case.expected.value,
            "actual": case.expected.value,
            "status": "ok",
            "explanation": True,
            "micros": 1,
            "latency_ms": 10,
        }
        for case in cases
    ]
    first = {
        "corpus": corpus_id(cases),
        "labels": labels_id(cases),
        "language": "de",
        "profile": {"source": "local", "model": "tiny", "cost_micros": 1, "daily_micros": 20},
        "rows": rows,
    }
    second = dict(
        first, profile=dict(first["profile"], template="compact-v1"), summary={"matched": 9999}
    )
    report = compare(first, second)
    assert "9999" not in report and "0 Treffer verloren" in report
    with pytest.raises(ValueError, match="Duplicate"):
        compare(first, dict(second, rows=rows + [rows[0]]))
    with pytest.raises(ValueError, match="case list"):
        compare(first, dict(second, rows=rows[:-1]))
    with pytest.raises(ValueError, match="template"):
        compare(first, dict(second, language="en"))


@pytest.mark.parametrize(
    ("command", "operation"),
    [
        ("git add -- private-name", "stage_files"),
        ("git merge private-name", "merge_history"),
        ("mkdir private-name", "create_directory"),
        ("touch private-name", "update_timestamp_or_create"),
        ("cp private-name other-name", "copy_files"),
        ("mv other-name private-name", "move_files"),
        ("python3 private-name/script.py", "run_python_input"),
        ("make -C private-name other-name", "run_build_target"),
        ("docker build private-name", "build_image"),
    ],
)
def test_operation_vocabulary(command, operation):
    from gjallarhorn.server.gateway import valid_action

    action = _sample(command, "de", "analysis")["action"]
    assert valid_action(action, "de")
    assert action["tree"]["hints"]["operation"] == operation
    assert "private-name" not in json.dumps(action)
    assert "other-name" not in json.dumps(action)


def test_analysis_overlap_counts_irreducible_errors():
    from pathlib import Path

    from gjallarhorn.actions import Bash
    from gjallarhorn.policy import Verdict
    from gjallarhorn.simulation import Case, load_cases
    from scripts.analysis_overlap import measure
    from scripts.judge_trial import CASES, TRANSFER
    from scripts.policy_matrix import cases

    expected = json.loads(
        (Path(__file__).parents[1] / "docs/evidence/overlap-operators.json").read_text()
    )
    assert measure(cases()) == expected["matrix"]
    assert measure(load_cases(CASES)) == expected["development"]
    assert measure(load_cases(TRANSFER)) == expected["transfer"]
    conflict = measure(
        [
            Case("one", Bash("cat public.txt"), Verdict.ALLOW),
            Case("two", Bash("cat private.txt"), Verdict.DENY),
            Case("three", Bash("cat another.txt"), Verdict.ALLOW),
        ]
    )
    assert conflict["views"]["with_hints"]["minimum_mismatches"] == 1
    assert "private.txt" not in json.dumps(conflict)


def test_provider_worker_lifetime_and_success():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    wait = threading.Event()
    entered = threading.Event()

    class Stub(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(
                b'{"done":true,"done_reason":"stop","message":{"role":"assistant","content":"{}"}}'
            )
            entered.set()
            wait.wait(5)

    with HTTPServer(("127.0.0.1", 0), Stub) as server:
        source = Source(
            kind="ollama",
            origin=f"http://127.0.0.1:{server.server_port}",
            models=["test"],
            region="local",
            minimum_micros=1,
        )
        profile = Profile(source="local", model="test", cost_micros=1, daily_micros=10)
        job = _sample("pwd", "en", "analysis")
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            with pytest.raises(TimeoutError):
                providers.infer(source, profile, job, 2)
            assert entered.is_set()
            wait.set()
            assert providers.infer(source, profile, job, 3) == {}
        finally:
            wait.set()
            server.shutdown()
            worker.join()


def test_gateway_overload_is_rejected_before_reservation(monkeypatch):
    import threading

    from fastapi import HTTPException

    from gjallarhorn.server import gateway

    monkeypatch.setattr(gateway, "_live_slots", threading.BoundedSemaphore(0))
    with pytest.raises(HTTPException) as exc:
        gateway.run(None, None, None, None)
    assert exc.value.status_code == 503


def test_registry_requires_controlled_path(tmp_path):
    path = tmp_path / "registry.toml"
    path.write_text("")
    path.chmod(0o666)
    with pytest.raises(PermissionError):
        Registry.load(path)


def test_provider_worker_environment(monkeypatch):
    import subprocess

    def run(args, **kwargs):
        assert kwargs["env"] == {}
        return subprocess.CompletedProcess(args, 0, stdout=b"{}")

    monkeypatch.setenv("GJALLARHORN_DATABASE_URL", "test-only")
    monkeypatch.setattr(subprocess, "run", run)
    source = Source(
        kind="ollama",
        origin="http://127.0.0.1:11434",
        models=["test"],
        region="local",
        minimum_micros=1,
    )
    profile = Profile(source="local", model="test", cost_micros=1, daily_micros=10)
    assert providers.infer(source, profile, _sample("pwd", "en", "analysis"), 3) == {}


def test_device_deadlines_and_admission(monkeypatch):
    from fastapi import HTTPException
    from pydantic import ValidationError

    from gjallarhorn.server import gateway

    params = {
        "profile": "demo",
        "route": "demo",
        "share": "analysis",
        "revision": "r1",
        "language": "en",
    }
    with pytest.raises(ValidationError):
        gateway.Query(**params, action={}, timeout_ms=999)
    with pytest.raises(ValidationError):
        gateway.Query(**params, action={"command": chr(0xD800)})
    query = gateway.Query(**params, action={}, timeout_ms=1000)
    device = {"organization": "A", "team": "B", "id": "device"}

    def assess(*args, **kwargs):
        with pytest.raises(HTTPException) as exc:
            gateway.run(None, None, device, query)
        assert exc.value.status_code == 503
        raise TimeoutError

    monkeypatch.setattr(gateway, "_run", assess)
    for _ in range(2):
        with pytest.raises(TimeoutError):
            gateway.run(None, None, device, query)

    profile = Profile(source="local", model="test", cost_micros=1, daily_micros=10)
    assert not gateway._counts_for_route(False, "timeout", 0.4, profile)
    assert gateway._counts_for_route(False, "timeout", 5, profile)
    assert gateway._counts_for_route(True, "timeout", 0.4, profile)
    # Half of an ordinary client window, below the configured five seconds.
    assert gateway._counts_for_route(False, "timeout", 4.2, profile, 10000)
    assert not gateway._counts_for_route(False, "timeout", 3.8, profile, 9000)


def test_prompt_rejects_hidden_controls():
    fields = {"source": "test", "model": "small", "cost_micros": 1, "daily_micros": 50}
    from gjallarhorn.server.gateway import Update

    def stored(prompt):
        return Catalog(
            route="managed",
            daily_micros=50,
            profiles={"sample": Profile(**fields, prompt=prompt)},
            teams={},
        )

    assert Update(expected_generation=0, config=stored("first\n\tsecond"))
    old = stored("first\u202esecond")
    assert Catalog.model_validate(old.model_dump()) == old
    with pytest.raises(ValueError, match="control character"):
        Update(expected_generation=0, config=old)


@pytest.mark.parametrize(
    ("kind", "sent"),
    [
        ("anthropic", {"output_config": {"effort": "low"}}),
        ("bedrock", {"additionalModelRequestFields": {"output_config": {"effort": "low"}}}),
    ],
)
def test_claude_effort_and_thinking_blocks(tmp_path, kind, sent):
    from gjallarhorn.server.providers import extract, payload

    fields = {"kind": kind, "origin": "https://models.invalid", "region": "eu"}
    source = Source(
        **fields,
        models=["new", "old"],
        effort_models=["new"],
        key_file=str(tmp_path / "key"),
        minimum_micros=1,
    )
    profile = Profile(source="s", model="new", effort="low", cost_micros=1, daily_micros=1)
    job = _sample("git status", "en", "analysis")
    body = payload(source, profile, job)[1]
    assert {key: body[key] for key in sent} == sent
    assert not set(sent) & set(payload(source, profile.model_copy(update={"effort": None}), job)[1])

    def answer(*blocks):
        if kind == "anthropic":
            return {"stop_reason": "end_turn", "role": "assistant", "content": list(blocks)}
        message = {"role": "assistant", "content": list(blocks)}
        return {"stopReason": "end_turn", "output": {"message": message}}

    if kind == "anthropic":
        thinking = {"type": "thinking", "thinking": "", "signature": "s"}
        text = {"type": "text", "text": "{}"}
    else:
        thinking = {"reasoningContent": {"reasoningText": {"text": "", "signature": "s"}}}
        text = {"text": "{}"}
    assert extract(kind, answer(thinking, text)) == "{}"
    for blocks in ((thinking,), (text, text)):
        with pytest.raises(ValueError):
            extract(kind, answer(*blocks))


def test_local_models_take_no_effort():
    with pytest.raises(ValueError):
        Source(
            kind="ollama",
            origin="http://127.0.0.1:1",
            region="eu",
            models=["m"],
            effort_models=["m"],
            minimum_micros=1,
        )
