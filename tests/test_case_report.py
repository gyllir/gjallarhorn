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
