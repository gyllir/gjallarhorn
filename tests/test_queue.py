"""Managed queue recovery, consent and local concurrency."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("pydantic")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gjallarhorn.bundle import issue
from gjallarhorn.cli import run_hook
from gjallarhorn.client import Client, activate, upload
from gjallarhorn.local import Config

EXAMPLES = Path(__file__).parents[1] / "examples"
EVENT = (EXAMPLES / "status.json").read_bytes()
LIMIT = 65536


@pytest.fixture
def queue(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "device.toml"
    path.write_text(f'''mode = "enforce"
audit_queue_bytes = {LIMIT}
audit = "events.jsonl"
policy = "snapshot.json"
[managed]
organization="test"
team="A"
device="workstation-for-log-rotation-tests-0001"
public_key="{key.public_key().public_bytes_raw().hex()}"
''')
    config = Config.load(path)
    activate(
        config,
        issue(
            key,
            {
                "organization": "test",
                "team": "A",
                "device": "workstation-for-log-rotation-tests-0001",
                "generation": 1,
                "revision": "A1",
                "policy": (EXAMPLES / "team-a.toml").read_text(),
            },
        ),
    )
    return path, config, Client("http://127.0.0.1:8000", "unused")


@pytest.mark.parametrize("bad", ["0", "true", "65535", "16777217", '"65536"'])
def test_queue_bounds(queue, bad):
    path, _, _ = queue
    path.write_text(path.read_text().replace(f"= {LIMIT}", f"= {bad}"))
    with pytest.raises(ValueError):
        Config.load(path)


def test_standalone_retains_full_audit(tmp_path):
    path = tmp_path / "local.toml"
    path.write_text((EXAMPLES / "local.toml").read_text() + f"\naudit_queue_bytes={LIMIT}\n")
    with pytest.raises(ValueError):
        Config.load(path)


def ids(config):
    return [json.loads(line)["request_id"] for line in config.audit.read_text().splitlines()]


def test_bounded_queue_full_then_drained(queue, monkeypatch):
    path, config, client = queue
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: run_hook(path, EVENT), range(230)))
    assert LIMIT - 1024 < config.audit.stat().st_size <= LIMIT
    assert 0 < len(ids(config)) == results.count("") < len(results)
    assert "audit_unavailable" in run_hook(path, EVENT)
    path.write_text(path.read_text().replace("enforce", "observe"))
    assert run_hook(path, EVENT) == ""
    original = ids(config)
    sent = []

    def receive(method, url, body):
        sent.append(body["request_id"])
        return body

    monkeypatch.setattr(client, "request", receive)
    assert upload(client, config, incremental=True) == 100
    assert ids(config) == original[100:]
    assert run_hook(path, EVENT) == ""
    new = ids(config)[-1]
    remaining = len(original) - 99
    while remaining:
        batch = upload(client, config, incremental=True)
        assert batch == min(remaining, 100)
        remaining -= batch
    assert sent == original + [new]
    assert upload(client, config, incremental=True) == 0


def test_append_during_network_and_interrupted_compaction(queue, monkeypatch):
    path, config, client = queue
    for _ in range(120):
        assert run_hook(path, EVENT) == ""
    initial = ids(config)
    received = []

    def send(method, url, body):
        if not received:
            # Callback runs while the uploader is waiting for the server.
            assert run_hook(path, EVENT) == ""
        received.append(body["request_id"])
        return body

    monkeypatch.setattr(client, "request", send)
    import gjallarhorn.client as module

    real = module.atomic_write

    def fail(target, raw):
        if target == config.audit:
            raise OSError("no space")
        real(target, raw)

    monkeypatch.setattr(module, "atomic_write", fail)
    with pytest.raises(OSError, match="no space"):
        upload(client, config, incremental=True)
    preserved = ids(config)
    assert preserved[:-1] == initial
    assert received == initial[:100]
    monkeypatch.setattr(module, "atomic_write", real)
    assert upload(client, config, incremental=True) == 21
    assert received == preserved
    assert config.audit.read_bytes() == b""
    assert run_hook(path, EVENT) == ""
    assert upload(client, config, incremental=True) == 1


def test_successful_compaction_preserves_concurrent_tail(queue, monkeypatch):
    path, config, client = queue
    for _ in range(130):
        run_hook(path, EVENT)
    initial = ids(config)

    def send(method, url, body):
        if body["request_id"] == initial[-31]:
            assert run_hook(path, EVENT) == ""
        return body

    monkeypatch.setattr(client, "request", send)
    assert upload(client, config, incremental=True) == 100
    assert ids(config)[:-1] == initial[100:]
    assert len(ids(config)) == 31
    assert upload(client, config, incremental=True) == 31
