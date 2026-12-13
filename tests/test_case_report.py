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


def test_queue_retries_keep_scopes_and_ciphertext_separate(tmp_path):
    import base64
    import hashlib
    from types import SimpleNamespace
    from uuid import uuid4

    from gjallarhorn.control import _write
    from gjallarhorn.evidence import flush

    scope = {"organization": "sample", "team": "A", "device": "pilot"}
    archive = SimpleNamespace(directory=tmp_path, queue_for_vault=True)
    config = SimpleNamespace(
        trust=SimpleNamespace(**scope), reviewer=SimpleNamespace(archive=archive)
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
    entry("b", "A")
    calls = []

    def request(method, url, body):
        calls.append(body["challenge"])
        return {"sha256": digest if len(calls) > 1 else "wrong"}

    client = SimpleNamespace(request=request)
    assert flush(client, config, 1) == {"sent": 0, "failed": 1, "pending": 2}
    assert not calls
    assert flush(client, config, 1) == {"sent": 0, "failed": 1, "pending": 2}
    assert flush(client, config) == {"sent": 1, "failed": 1, "pending": 1}
    assert calls == ["b" * 64] * 2
    assert len(list(tmp_path.glob("*.sealed"))) == 2
