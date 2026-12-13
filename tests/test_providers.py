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
    assert providers.infer(source, profile, job, 1) == {}
    Connection.status = 307
    with pytest.raises(ValueError, match="unavailable"):
        providers.infer(source, profile, job, 1)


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
    assert not valid_action(
        dict(action, reference={"category": "shell.exec", "text": "arbitrary"}), "de"
    )
    action["tree"]["hints"] = {"operation": "arbitrary"}
    assert not valid_action(action, "de")
