# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import os
import time
from datetime import UTC, datetime, timedelta

import pytest

pytest.importorskip("cryptography")
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.bundle import encoded
from gjallarhorn.case_report import IDENTITY, resolve


def test_independent_enrollment_covers_every_step():
    def pub(key):
        return key.public_key().public_bytes_raw().hex()

    registrar = Ed25519PrivateKey.generate()
    reviewer = pub(Ed25519PrivateKey.generate())
    now = datetime.now(UTC)
    event = {"organization": "demo", "team": "A", "device": "host1"}
    binding = {
        **event,
        "reviewer": reviewer,
        "uid": os.getuid(),
        "account": "example",
        "from": (now - timedelta(hours=1)).isoformat(),
        "until": (now + timedelta(hours=1)).isoformat(),
    }
    data = {"binding": binding, "signature": registrar.sign(IDENTITY + encoded(binding)).hex()}
    steps = [{"fields": {"timestamp_ns": time.time_ns()}}]
    document = {
        "reviewer": reviewer,
        "challenge": {
            "record": {"uid": os.getuid()},
            "event": dict(event, timestamp=now.isoformat()),
        },
        "result": {"steps": steps},
    }
    assert resolve(data, pub(registrar), document) == "example"
    with pytest.raises(InvalidSignature):
        resolve(dict(data, binding=dict(binding, account="changed")), pub(registrar), document)
    with pytest.raises(ValueError):
        resolve(data, pub(registrar), dict(document, reviewer=pub(Ed25519PrivateKey.generate())))
    steps.append({"fields": {"timestamp_ns": time.time_ns() + 7200 * 10**9}})
    with pytest.raises(ValueError):
        resolve(data, pub(registrar), document)


@pytest.mark.parametrize("private", [True, False])
def test_queue_retries_keep_scopes_and_ciphertext_separate(tmp_path, private):
    import base64
    import hashlib
    from types import SimpleNamespace
    from uuid import uuid4

    from gjallarhorn.control import _write
    from gjallarhorn.evidence import flush

    scope = {"organization": "sample", "team": "A", "device": "pilot"}
    archive = SimpleNamespace(directory=tmp_path, queue_for_vault=True)
    config = SimpleNamespace(
        endpoint=None, trust=SimpleNamespace(**scope), reviewer=SimpleNamespace(archive=archive)
    )
    digest = hashlib.sha256(b"example").hexdigest()

    def entry(letter, team):
        name = letter * 64
        _write(tmp_path / (name + ".sealed"), base64.b64encode(b"example").decode())
        marker = tmp_path / (name + ".pending")
        _write(
            marker,
            encoded(
                {
                    "challenge": name,
                    "request_id": str(uuid4()),
                    "scope": dict(scope, team=team),
                    "fingerprint": digest,
                }
            ).decode(),
        )
        os.utime(marker, (0, 0))

    entry("a", "B")
    if not private:
        (tmp_path / ("a" * 64 + ".pending")).chmod(0o644)
    entry("b", "A")
    calls = []

    def request(method, url, body):
        calls.append(body["challenge"])
        return {"sha256": digest if len(calls) > 1 else "wrong"}

    client = SimpleNamespace(receipt=request)
    if private:
        assert flush(client, config, 1) == {"sent": 0, "failed": 1, "pending": 2}
        assert not calls
    assert flush(client, config, 1) == {"sent": 0, "failed": 1 if private else 2, "pending": 2}
    assert flush(client, config, 10 if private else 1) == {"sent": 1, "failed": 1, "pending": 1}
    assert calls == ["b" * 64] * 2
    assert len(list(tmp_path.glob("*.sealed"))) == 2


def test_host_report_independent_of_review(tmp_path):
    import subprocess
    from uuid import uuid4

    from gjallarhorn.evidence import digest
    from gjallarhorn.execution import DOMAIN, inspect

    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw().hex()
    event = {
        "organization": "demo",
        "team": "A",
        "device": "test",
        "request_id": str(uuid4()),
        "kind": "shell.exec",
    }
    action = {"command": "pwd", "cwd": str(tmp_path)}
    decision = {
        "challenge": {"event": event, "action": action},
        "result": {"outcome": "confirmed", "steps": [{"fields": {"timestamp_ns": time.time_ns()}}]},
    }
    # Fixed local process only. No user-supplied command or shell.
    process = subprocess.run(["pwd"], cwd=tmp_path, check=True, capture_output=True)
    observed = {
        **event,
        "action_sha256": digest(action),
        "observed_at": datetime.now(UTC).isoformat(),
        "state": "exited",
        "exit_code": process.returncode,
    }

    def signed(**changes):
        data = observed | changes
        return {"observation": data, "signature": key.sign(DOMAIN + encoded(data)).hex()}

    assert "Investigate" not in dict(inspect(signed(), public, decision, "continue"))
    assert "Investigate" in dict(inspect(signed(), public, decision, "block"))
    assert "Investigate" in dict(
        inspect(signed(action_sha256="b" * 64), public, decision, "continue")
    )
    assert "Investigate" in dict(
        inspect(signed(observed_at="2025-01-01T00:00:00+00:00"), public, decision, "continue")
    )
    assert "Investigate" not in dict(
        inspect(signed(state="prevented", exit_code=None), public, decision, "block")
    )
    for changes in (
        {"request_id": str(uuid4())},
        {"team": "B"},
        {"exit_code": False},
        {"state": "started"},
    ):
        with pytest.raises(ValueError):
            inspect(signed(**changes), public, decision, "continue")
    tampered = signed()
    tampered["observation"]["exit_code"] = 1
    with pytest.raises(InvalidSignature):
        inspect(tampered, public, decision, "continue")


def test_report_marks_a_conditional_response():
    from gjallarhorn.case_report import _response

    assert _response({"response": "continue"})[1] == "continue"
    assert _response({"response": "block", "receipt_required": True})[1] == "block"
    assert "only after" in _response({"response": "continue", "receipt_required": True})[1]


def test_report_names_the_factor_that_was_verified():
    from gjallarhorn.case_report import _factor

    assert _factor("a" * 66 + "00") == ("FIDO2 assertion", "Verified")
    assert _factor(None) == ("FIDO2 assertion", "None")
    name, value = _factor("ff" + "a" * 64 + "00")
    assert name == "Federated MFA" and "No FIDO2" in value
