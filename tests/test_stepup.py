# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import asyncio
import json
import time
from dataclasses import replace
from urllib.parse import urlencode

import pytest

pytest.importorskip("fastapi")
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException, Request

from gjallarhorn import login, stepup
from gjallarhorn.policy import Policy
from gjallarhorn.server.stepup import verifier


def test_isolated_approval_verifier(tmp_path, issuer, monkeypatch):
    cfg, issue, _ = issuer
    signer = Ed25519PrivateKey.generate()
    pin = "ff" + signer.public_key().public_bytes_raw().hex()
    key = tmp_path / "signer"
    key.write_bytes(signer.private_bytes_raw())
    key.chmod(0o600)
    reviewer = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    other = "02" * 32
    config = tmp_path / "verifier.toml"
    config.write_text(f'''issuer="{cfg.issuer}"
public_key_file="issuer.pem"
signing_key="signer"
key_id="{cfg.key_id}"
client_id="approval"
acr="urn:pilot:verified"
[subjects]
"{reviewer}"="subject-01"
"{other}"="other"
''')
    public = tmp_path / "issuer.pem"
    public.chmod(0o666)
    with pytest.raises(PermissionError):
        verifier(config)
    public.chmod(0o644)
    app = verifier(config)

    def request(form):
        async def receive():
            return {"type": "http.request", "body": urlencode(form).encode()}

        req = Request(
            {"type": "http", "headers": [(b"content-type", b"application/x-www-form-urlencoded")]},
            receive,
        )
        response = asyncio.run(app.routes[0].endpoint(req))
        return json.loads(response.body)

    message = b"one signed decision"
    nonce = stepup.commitment(reviewer, message).hex()
    now = int(time.time())
    fields = {
        "aud": "approval",
        "nonce": nonce,
        "mfa_nonce": nonce,
        "acr": "urn:pilot:verified",
        "mfa_time": now,
        "auth_time": now,
        "headers": {"typ": "JWT"},
    }

    def token(**changes):
        return issue(**(fields | changes))

    def form(**changes):
        return {"nonce": nonce, "reviewer": reviewer, "id_token": token(**changes)}

    for change in (
        {"omit": ["mfa_time"]},
        {"mfa_time": now - 80},
        {"auth_time": now - 80},
        {"omit": ["mfa_nonce"]},
        {"nonce": "different"},
        {"mfa_nonce": "different"},
        {"sub": "other"},
        {"azp": "other"},
        {"aud": "other"},
        {"acr": "password"},
        {"headers": {"typ": "at+jwt"}},
    ):
        with pytest.raises(HTTPException) as error:
            request(form(**change))
        assert error.value.status_code == 403
    proof = request(form())["proof"]
    stepup.verify(pin, proof, reviewer, message)
    for user, data in ((other, message), (reviewer, b"other")):
        with pytest.raises(InvalidSignature):
            stepup.verify(pin, proof, user, data)
    wrong = request(form(sub="other") | {"reviewer": other})["proof"]
    with pytest.raises(InvalidSignature):
        stepup.verify(pin, wrong, reviewer, message)
    client = tmp_path / "reviewer.toml"
    client.write_text(f'''issuer="{cfg.issuer}"
authorize="{cfg.issuer}/authorize"
token="{cfg.issuer}/token"
client_id="approval"
port=12345
acr="urn:pilot:verified"
broker="https://approval.example.test/approve"
broker_key="{pin[2:]}"
''')

    def authorize(*args, approval):
        assert approval[0] == nonce
        return "http://127.0.0.1:12345/callback", "code"

    monkeypatch.setattr(login, "_authorize", authorize)
    monkeypatch.setattr(
        login,
        "_json",
        lambda url, context, form, **kwargs: (
            {"id_token": token()} if url.endswith("/token") else request(form)
        ),
    )
    assert stepup.approve(client, reviewer, message, pin, now + 60) == proof

    def down(*args, **kwargs):
        raise TimeoutError

    monkeypatch.setattr(login, "_json", down)
    with pytest.raises(TimeoutError):
        stepup.approve(client, reviewer, message, pin, now + 60)
    baseline = Policy.parse(
        f'''version=3
revision="org"
personal_review=true
reviewer_keys=["{reviewer}"]
rules=[]
[confirmation]
deny="mfa"
[factors]
"{reviewer}"="{pin}"
'''.encode(),
        deny_only=True,
    )
    team = Policy("team", (), version=3, baseline=baseline)
    assert team.verification("deny", reviewer) == pin
    with pytest.raises(ValueError):
        replace(team, confirmation=(("deny", "fido2"),)).verification("deny", reviewer)


@pytest.mark.parametrize("slow", ["token", "broker"])
def test_stepup_deadline(tmp_path, monkeypatch, slow):
    path = tmp_path / "review.toml"
    pin = "ff" + "ab" * 32
    path.write_text(f'''issuer="https://issuer.test"
authorize="https://issuer.test/auth"
token="https://issuer.test/token"
client_id="approval"
port=12345
acr="verified"
broker="https://broker.test/broker"
broker_key="{pin[2:]}"
''')
    monkeypatch.setattr(login, "_authorize", lambda *a, **kw: ("redirect", "code"))
    monkeypatch.setattr(stepup, "verify", lambda *args: None)

    def exchange(url, *args, **kwargs):
        if url.endswith(slow):
            time.sleep(0.65)
        return {"id_token": "token", "proof": "proof"}

    monkeypatch.setattr(login, "_json", exchange)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        stepup.approve(path, "ab" * 32, b"action", pin, time.time() + 0.2)
    assert time.monotonic() - start < 0.5
