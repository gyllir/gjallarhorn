# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import base64
import hashlib
import io
import json
import ssl
from urllib.parse import urlencode

import pytest

pytest.importorskip("jwt")
from gjallarhorn import control, login

ISSUER = "https://issuer.example.test"
META = {
    "issuer": ISSUER,
    "authorization_response_iss_parameter_supported": True,
    "authorization_endpoint": ISSUER + "/authorize",
    "token_endpoint": ISSUER + "/token",
}


@pytest.mark.parametrize(
    "query",
    [
        {"iss": ISSUER, "code": "code"},
        {"state": "expected", "code": "code"},
        {"state": "wrong", "iss": ISSUER, "code": "code"},
        {"state": "expected", "iss": ISSUER + "/other", "code": "code"},
        {"state": "expected", "iss": ISSUER, "code": ""},
        {"state": "expected", "iss": ISSUER, "code": "code", "error": "denied"},
        {"state": "expected", "iss": ISSUER, "code": "code", "access_token": "extra"},
    ],
)
def test_callback_requires_unambiguous_state_and_issuer(query):
    assert login._callback("/callback?" + urlencode(query), "expected", ISSUER) is None


def test_single_use_code_response():
    query = urlencode(
        {"state": "opaque", "iss": ISSUER, "code": "code", "session_state": "session"}
    )
    assert login._callback("/callback?" + query, "opaque", ISSUER) == "code"
    for path in (
        "/other?" + query,
        "/callback?" + query + "&code=again",
        "/callback?" + query + "X" * 8192,
    ):
        assert login._callback(path, "opaque", ISSUER) is None


@pytest.mark.parametrize(
    "metadata",
    [
        {"issuer": ISSUER + "/other"},
        {"authorization_response_iss_parameter_supported": False},
        {"authorization_endpoint": "https://other.example.test/auth"},
        {"token_endpoint": "http://issuer.example.test/token"},
        {"token_endpoint": ISSUER + ":8443/token"},
        {"token_endpoint": ISSUER + "/token#frag"},
        {"token_endpoint": ISSUER + "/token?arg=value"},
        {"token_endpoint": ISSUER + "//other"},
        {"token_endpoint": ISSUER + "/a\nb"},
        {"token_endpoint": "https://name@issuer.example.test/token"},
    ],
)
def test_reject_metadata_before_opening_browser(issuer, monkeypatch, metadata):
    monkeypatch.setattr(login, "_json", lambda *args: META | metadata)
    monkeypatch.setattr(login, "_authorize", lambda *_: pytest.fail("Unexpected browser"))
    with pytest.raises(ValueError):
        login.login(issuer[0], "read")


def test_login_validates_pkce_and_persists_only_requested_access(
    issuer, monkeypatch, capsys, tmp_path
):
    config, issue, path = issuer
    output = tmp_path / "credentials"
    redirect = "http://127.0.0.1:8800/callback"
    challenges = []
    replies = []
    read = issue(scope="gjallarhorn:read")
    admin = issue()

    def authorize(url, authority, client_id, scope, challenge, port):
        assert url == META["authorization_endpoint"]
        assert authority == config.issuer and client_id == config.client_id
        assert scope == "gjallarhorn:read" and port == 8800
        challenges.append(challenge)
        return redirect, "trial-code"

    def request(url, context, form=None):
        if form is None:
            assert url == ISSUER + "/.well-known/openid-configuration"
            return META
        assert url == META["token_endpoint"]
        verifier = form.pop("code_verifier")
        assert 43 <= len(verifier) <= 128
        expected = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        assert challenges[-1] == expected
        assert form == {
            "grant_type": "authorization_code",
            "code": "trial-code",
            "client_id": config.client_id,
            "redirect_uri": redirect,
        }
        return replies.pop()

    monkeypatch.setattr(login, "_authorize", authorize)
    monkeypatch.setattr(login, "_json", request)
    cmd = ["login", "--federation", str(path), "--port", "8800", "--output", str(output)]
    for token in [admin, issue(scope="gjallarhorn:read", aud="wrong"), "malformed"]:
        replies.append({"token_type": "Bearer", "access_token": token})
        assert control.main(cmd) == 1
        assert not output.exists()
        out = capsys.readouterr()
        assert token not in out.err and not out.out
    replies.append({"token_type": "Bearer", "access_token": read, "refresh_token": "never-store"})
    assert control.main(cmd) == 0
    assert len(set(challenges)) == 4
    out = capsys.readouterr()
    assert json.loads(out.out) == {"scope": "read", "output": str(output)}
    assert not out.err
    assert output.read_text() == read and output.stat().st_mode & 0o777 == 0o600
    assert control.main(cmd) == 1 and len(challenges) == 4


def test_only_verified_cancellation_ends_login():
    params = {"state": "opaque", "iss": ISSUER, "error": "access_denied"}
    query = "/callback?" + urlencode(params)
    with pytest.raises(PermissionError):
        login._callback(query, "opaque", ISSUER)
    assert login._callback(query, "other", ISSUER) is None


@pytest.mark.parametrize("answered", [True, False])
@pytest.mark.parametrize("approval", [True, False])
def test_login_expires_after_the_computer_slept(monkeypatch, approval, answered):
    from types import SimpleNamespace

    now, waits = [1000.0], []

    class Server:
        server_port = 8800

        def __init__(self, _, handler):
            self.handler = handler

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def handle_request(self):
            assert not waits, "Expired request still open"
            waits.append(self.timeout)
            now[0] += 200
            if answered:
                # The browser answered while the computer slept.
                request = self.handler.__new__(self.handler)
                request.path, request.headers = "/callback", Headers()
                request.wfile = io.BytesIO()
                request.request_version, request.requestline = "HTTP/1.1", ""
                request.do_GET()

    class Headers:
        def get_all(self, _):
            return ["127.0.0.1:8800"]

    monkeypatch.setattr(login, "HTTPServer", Server)
    monkeypatch.setattr(login, "_callback", lambda *_: "code")
    # Only the wall clock advances during sleep.
    clock = SimpleNamespace(time=lambda: now[0], monotonic=lambda: 5.0)
    monkeypatch.setattr(login, "time", clock)
    with pytest.raises(TimeoutError):
        login._authorize(
            "https://issuer.test",
            ISSUER,
            "client",
            "openid",
            "challenge",
            0,
            approval=("nonce", 1050.0, "acr") if approval else None,
        )
    assert waits == [1]


def test_console_login_without_token_file(issuer, monkeypatch, tmp_path, capsys):
    from gjallarhorn import console

    config, issue, path = issuer
    token = issue(scope="gjallarhorn:read")
    expiry = config.authenticate(token).expires
    seen = []

    def mock_login(conf, role, port, ca):
        assert (conf.issuer, role, port, ca) == (
            config.issuer,
            "read",
            8800,
            tmp_path / "issuer-ca",
        )
        return token, expiry

    def serve(client, port, *, expires):
        assert client.token == token and expires == expiry
        seen.append(port)

    monkeypatch.setattr(login, "login", mock_login)
    monkeypatch.setattr(console, "serve", serve)
    before = set(tmp_path.iterdir())
    assert (
        control.main(
            [
                "console",
                "--url",
                "http://127.0.0.1:8000",
                "--federation",
                str(path),
                "--login-port",
                "8800",
                "--issuer-ca-file",
                str(tmp_path / "issuer-ca"),
                "--port",
                "8888",
            ]
        )
        == 0
    )
    assert seen == [8888]
    out = capsys.readouterr()
    assert token not in out.out + out.err
    assert set(tmp_path.iterdir()) == before
    args = ["console", "--token-file", str(path), "--scope", "read"]
    assert control.main(args) == 1
    assert "Provide --url" in capsys.readouterr().err
    assert control.main([*args, "--url", "http://127.0.0.1:8000"]) == 1
    assert "console failed (ValueError)" in capsys.readouterr().err
    assert seen == [8888]


def test_budget_login_needs_a_mapped_team_before_browser(issuer, monkeypatch):
    cfg = issuer[0]
    monkeypatch.setattr(login, "_json", lambda *_: pytest.fail("Unexpected issuer contact"))
    for scope, team in (("budget", None), ("budget", "missing"), ("read", "A")):
        with pytest.raises(ValueError, match="mapped team"):
            login.login(cfg, scope, budget_team=team)


@pytest.mark.parametrize("port", ["", ":8443"])
def test_ipv6_issuer(monkeypatch, port):
    seen = []

    class Connection(login.HTTPSConnection):
        def request(self, *_):
            seen.append((self.host, self.port))
            raise ConnectionError

    monkeypatch.setattr(login, "HTTPSConnection", Connection)
    with pytest.raises(ConnectionError):
        login._json(f"https://[2001:db8::ab]{port}/realms/staff", ssl.create_default_context())
    assert seen == [("2001:db8::ab", int(port[1:] or 443))]


def test_equivalent_origin():
    url = ISSUER.upper() + ":443/token"
    assert login._endpoint(ISSUER, url) == url
    for port in (0, 444):
        with pytest.raises(ValueError):
            login._endpoint(ISSUER, ISSUER + f":{port}/token")


def test_offboard_printable_subject(issuer, tmp_path, monkeypatch):
    pytest.importorskip("psycopg")
    cfg, _, path = issuer
    subject = tmp_path / "subject"
    name = tmp_path / "idp"
    control._write(subject, "ab" * 32)
    control._write(name, "Renée Dupont\n")
    calls = []
    monkeypatch.setenv("GJALLARHORN_DATABASE_URL", "unused")
    monkeypatch.setattr("gjallarhorn.server.store.offboard", lambda *args: calls.append(args))
    assert (
        control.main(
            [
                "offboard",
                "--org",
                cfg.organization,
                "--subject-file",
                str(subject),
                "--federation",
                str(path),
                "--idp-subject-file",
                str(name),
            ]
        )
        == 0
    )
    assert calls[0][-1] == cfg.binding("Renée Dupont")
    with pytest.raises(ValueError):
        control._credential(name)
