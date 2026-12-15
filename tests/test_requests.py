# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import asyncio

import pytest

pytest.importorskip("fastapi")
from fastapi import HTTPException, Request

from gjallarhorn.event import Event
from gjallarhorn.server.requests import bounded_body, json_body


def rejected(chunks, status, headers=None):
    if headers is None:
        headers = [(b"content-type", b"application/json")]

    async def receive():
        chunk = chunks.pop(0)
        if isinstance(chunk, Exception):
            raise chunk
        return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}

    request = Request({"type": "http", "headers": headers}, receive)
    with pytest.raises(HTTPException) as exc:
        raw = asyncio.run(bounded_body(4096)(request))
        json_body(Event, 4096, None)(raw, None)
    assert exc.value.status_code == status
    assert "secret" not in exc.value.detail


def test_rejects_before_reading_declared_large_body():
    rejected([], 413, [(b"content-type", b"application/json"), (b"content-length", b"4097")])


def test_checks_size_while_streaming():
    chunks = [b" " * 4000, b"x" * 100, b"unused"]
    rejected(chunks, 413)
    assert chunks == [b"unused"]
    rejected([b"{}", TimeoutError()], 408)


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [(b"content-type", b"text/plain")],
        [(b"content-type", b"application/json"), (b"content-encoding", b"gzip")],
    ],
)
def test_require_plain_json(headers):
    rejected([], 415, headers)


@pytest.mark.parametrize(
    "payload",
    [b'{"secret":1,"secret":2}', b'{"secret":NaN}', b"\xff", b"[" * 5000, b'{"secret":true}'],
)
def test_invalid_requests_are_redacted(payload):
    rejected([payload], 413 if len(payload) > 4096 else 422)


def test_reject_missing_or_malformed_credentials_before_database_and_body(monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from gjallarhorn.server import api

    def unexpected(*args, **kwargs):
        pytest.fail("unexpected database or body access")

    monkeypatch.setattr(api.psycopg, "connect", unexpected)
    monkeypatch.setattr(Request, "stream", unexpected)
    app = api.create_app("", Ed25519PrivateKey.generate())
    messages = []

    async def send(message):
        messages.append(message)

    for headers in [[], [(b"authorization", b"Bearer a b")], [(b"authorization", b"Bearer a")] * 2]:
        messages.clear()
        scope = {
            "type": "http",
            "method": "POST",
            "path": "/v1/installed",
            "headers": headers,
            "query_string": b"",
        }
        asyncio.run(app(scope, unexpected, send))
        assert messages[0]["status"] == 401
