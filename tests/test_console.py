# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
from http.client import HTTPConnection
from threading import Thread

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("pydantic")
from gjallarhorn.client import Client, Rejected
from gjallarhorn.console import Console


class Local(Client):
    def __init__(self):
        super().__init__("http://127.0.0.1:8765", "private-test-credential")
        self.paths = []

    def request(self, method, path, body=None):
        self.paths.append((method, path))
        if path == "/v1/memberships":
            return [{"organization": "demo", "team": "A", "kind": "reader", "id": "read"}]
        raise OSError("private-test-credential")


@pytest.fixture
def unclaimed():
    with Console(Local()) as server:
        thread = Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(2)


@pytest.fixture
def console(unclaimed):
    assert request(unclaimed, b'{"op":"login"}', path="/session")[0] == 200
    return unclaimed


def request(server, body=None, path="/rpc", headers=None, *, upstream=False):
    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
    try:
        if body is None:
            connection.request("GET", path, headers=headers or {})
        else:
            fields = {
                "Content-Type": "application/json",
                "Origin": server.origin,
                "X-Console-Session": server.key if path == "/session" else server.session,
            }
            fields.update(headers or {})
            connection.request("POST", path, body=body, headers=fields)
        result = connection.getresponse()
        raw = result.read()
        assert result.getheader("X-Console-Upstream") == ("1" if upstream else None)
        assert server.client.token.encode() not in raw and server.key.encode() not in raw
        assert result.getheader("Cache-Control") == "no-store"
        assert result.getheader("Server") == "Gjallarhorn"
        assert "frame-ancestors 'none'" in result.getheader("Content-Security-Policy")
        return result.status, raw
    finally:
        connection.close()


def test_only_static_assets_are_public(console):
    for path in ("/", "/console.js", "/console.css"):
        assert request(console, path=path)[0] == 200
    for path in ("/config.toml", "/rpc", "/console.py"):
        assert request(console, path=path)[0] == 404
    assert request(console, path="/", headers={"Host": "localhost"})[0] == 404
    assert not console.client.paths


def test_console_session_scope_and_expiry(console):
    payload = b'{"op":"teams"}'
    for override in (
        {"Origin": "https://other.invalid"},
        {"Origin": "null"},
        {"Host": "other.invalid"},
        {"X-Console-Session": "other"},
    ):
        assert request(console, payload, headers=override)[0] == 403
    assert request(console, payload, headers={"Content-Type": "text/plain"})[0] == 400
    assert not console.client.paths
    status, raw = request(console, payload)
    assert status == 200 and json.loads(raw)[0]["kind"] == "reader"
    assert request(console, b'{"op":"close"}')[0] == 200
    assert request(console, payload)[0] == 403
    assert console.client.paths == [("GET", "/v1/memberships")]


@pytest.mark.parametrize(
    "body",
    [
        b'{"op":"teams","op":"teams"}',
        b'{"op":"other","team":"A"}',
        b'{"op":"report","team":"A/B"}',
        b'{"op":"apply","team":"A","policy":"bad","base":"invalid"}',
        b'{"op":"trace","device":"name","team":"A","id":"bad"}',
        b"[]",
        b'{"op":"audit","team":"A","filters":{"unrecognized":true}}',
    ],
)
def test_bad_request_never_forwarded(console, body):
    assert request(console, body)[0] == 422
    assert not console.client.paths


def test_only_remote_forbidden_marks_upstream(console, monkeypatch):
    def forbidden(*args, **kwargs):
        raise Rejected(403)

    monkeypatch.setattr(console.client, "request", forbidden)
    body = b'{"op":"teams"}'
    assert request(console, body, headers={"X-Console-Session": "invalid"})[0] == 403
    assert request(console, body, upstream=True)[0] == 403


def test_upstream_errors_are_redacted(console):
    assert request(console, b'{"op":"report","team":"A"}')[0] == 502
    assert console.client.paths == [("GET", "/v1/teams/A/report")]


def test_sample_check_stays_local(console):
    sample = {
        "op": "previewSamples",
        "team": "A",
        "language": "de",
        "disclosure": "analysis",
        "lines": [["allow", "cat first-private"], ["deny", "cat second-private"]],
    }

    def send():
        status, raw = request(console, json.dumps(sample).encode())
        assert not console.client.paths and b"private" not in raw
        return status, json.loads(raw) if status == 200 else None

    assert send() == (200, {"distinct": 1, "conflicts": [[1, 2]]})
    sample["disclosure"] = "command"
    assert send() == (200, {"distinct": 2, "conflicts": []})
    sample["lines"] *= 6
    assert send()[0] == 422


@pytest.mark.parametrize("disclosure", ["command", "analysis"])
def test_action_preview_shares_no_data_with_upstream(console, disclosure):
    cmd = "git restore --staged private-name"
    data = {
        "op": "previewAction",
        "team": "A",
        "language": "de",
        "disclosure": disclosure,
        "command": cmd,
    }
    status, raw = request(console, json.dumps(data).encode())
    assert status == 200 and not console.client.paths
    assert (b"private-name" in raw) == (disclosure == "command")
    action = json.loads(raw)
    assert action["tree"]["hints"]["restore_targets"] == ["staging_area"]
    assert action.get("command") == (cmd if disclosure == "command" else None)


def test_terminal_code_claimed_once(unclaimed):
    from concurrent.futures import ThreadPoolExecutor

    def exchange(_):
        return request(unclaimed, b'{"op":"login"}', path="/session")

    body = b'{"op":"teams"}'
    assert request(unclaimed, body)[0] == 403
    assert (
        request(unclaimed, b'{"op":"login"}', path="/session", headers={"Origin": "null"})[0] == 403
    )
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(exchange, range(4)))
    assert sorted(status for status, _ in results) == [200, 403, 403, 403]
    session = json.loads(next(raw for status, raw in results if status == 200))["session"]
    assert session != unclaimed.key
    assert request(unclaimed, body, headers={"X-Console-Session": unclaimed.key})[0] == 403
    assert request(unclaimed, body, headers={"X-Console-Session": session})[0] == 200


def test_default_port_has_no_suffix(monkeypatch):
    bind = Console.server_bind

    def on_80(self):
        bind(self)
        self.server_port = 80

    monkeypatch.setattr(Console, "server_bind", on_80)
    with Console(Local()) as server:
        assert server.origin == "http://127.0.0.1"


@pytest.mark.parametrize("layer", ["team", "organization", "rule"])
def test_summary_names_no_exception_that_a_confirmation_forbids(layer):
    from gjallarhorn.console import review_settings

    block = '[confirmation]\ndeny="block"\n'
    judge = '[command_judge]\nprofile="ai"\nprovider="ollama_chat"\nport=1\nmodel="m"\n'

    def shown(place):
        extra = ',confirmation="block"' if place == "rule" else ""
        team = (
            f'version=3\nrevision="t"\nrules=[{{id="r",effect="deny",argv=["pwd"]{extra}}}]\n'
            + '[judge]\nprofile="ai"\nshare="command"\n'
            + (block if place == "team" else "")
        )
        organization = (
            'version=3\nrevision="o"\nrules=[]\n[exceptions]\nsplit_required="explained"\n'
            + judge
            + (block if place == "organization" else "")
        )
        state = {"generation": 1, "policy": team, "baseline": {"policy": organization}}
        return review_settings(state)["exceptions"]

    assert shown(None) == {"unclassified": "review", "split_required": "explained"}
    assert shown(layer) == {"unclassified": "review", "split_required": "block"}


def test_suspend_cannot_extend_console_session(console):
    console.wall_deadline = 0
    assert request(console, b'{"op":"teams"}')[0] == 403
    assert not console.client.paths
