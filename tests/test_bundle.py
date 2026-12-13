import os
from dataclasses import replace
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn import bundle
from gjallarhorn.client import Client, activate
from gjallarhorn.local import Config
from gjallarhorn.policy import Mode

POLICY = (Path(__file__).parents[1] / "examples/team-a.toml").read_text()


@pytest.fixture
def signed(tmp_path):
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes_raw().hex()
    trust = bundle.Trust("pilot", "A", "test", pub)
    config = Config(Mode.ENFORCE, tmp_path / "policy.json", tmp_path / "audit.jsonl", trust)
    data = {
        "organization": "pilot",
        "team": "A",
        "device": "test",
        "generation": 1,
        "revision": "A1",
        "policy": POLICY,
    }
    return key, config, data


def test_expired_fails_closed_but_can_be_refreshed(signed, monkeypatch):
    key, config, data = signed
    now = 1000
    monkeypatch.setattr(bundle.time, "time", lambda: now)
    first = bundle.issue(key, data)
    activate(config, first)
    now += bundle.LIFETIME - 1
    assert config.load_policy().revision == "A1"
    now += 1
    with pytest.raises(ValueError, match="Expired"):
        config.load_policy()
    activate(config, bundle.issue(key, data))
    assert config.load_policy().revision == "A1"


@pytest.mark.parametrize("field", ["organization", "team", "device"])
def test_correct_key_wrong_scope(signed, field):
    key, config, data = signed
    with pytest.raises(ValueError, match="scope"):
        activate(config, bundle.issue(key, {**data, field: "other"}))


def test_wrong_key_and_signature_corruption(signed):
    key, config, data = signed
    other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    with pytest.raises(ValueError, match="signature"):
        activate(
            replace(config, trust=replace(config.trust, public_key=other)), bundle.issue(key, data)
        )
    envelope = bundle.issue(key, data)
    envelope["payload"]["generation"] = 99
    with pytest.raises(ValueError, match="signature"):
        activate(config, envelope)
    assert not config.policy.exists()


def test_interrupted_activation_preserves_last_good_snapshot(signed, monkeypatch):
    key, config, data = signed
    activate(config, bundle.issue(key, data))
    before = config.policy.read_bytes()

    def interrupted(*args):
        raise OSError("no space")

    monkeypatch.setattr(os, "replace", interrupted)
    with pytest.raises(OSError):
        activate(config, bundle.issue(key, dict(data, generation=2)))
    assert config.policy.read_bytes() == before
    assert len(list(config.policy.parent.iterdir())) == 2


def test_same_generation_cannot_change_policy(signed):
    key, config, data = signed
    activate(config, bundle.issue(key, data))
    with pytest.raises(ValueError, match="conflicting"):
        activate(config, bundle.issue(key, dict(data, policy=POLICY.replace("allow", "deny"))))


def test_future_bundle_rejected(signed, monkeypatch):
    key, config, data = signed
    envelope = bundle.issue(key, data)
    monkeypatch.setattr(bundle.time, "time", lambda: envelope["payload"]["issued"] - 31)
    with pytest.raises(ValueError, match="assignment"):
        activate(config, envelope)


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org",
        "https://x@invalid.example",
        "https://example.org/url",
        "ftp://localhost",
    ],
)
def test_no_cleartext_or_ambiguous_origins(url):
    with pytest.raises(ValueError):
        Client(url, "unused")
