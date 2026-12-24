# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
from dataclasses import replace

import pytest

from gjallarhorn.integrity import digest, verify
from gjallarhorn.local import Config, append_event, private_file


def test_authenticated_anchor(tmp_path):
    pytest.importorskip("cryptography")
    pytest.importorskip("nacl")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    public = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    path = tmp_path / "device.toml"
    path.write_text(f'''mode="enforce"
policy="snapshot"
audit="events"
audit_chain=true
audit_key_file="key"
[managed]
organization="org"
team="dev"
device="one"
public_key="{public}"
''')
    config = Config.load(path)
    key = tmp_path / "key"
    key.write_bytes(os.urandom(31))
    key.chmod(0o600)
    with pytest.raises(ValueError, match="32-byte"):
        append_event(config, {"test": 0})
    assert not config.audit.read_bytes()
    key.write_bytes(os.urandom(32))
    append_event(config, {"test": 1})
    append_event(config, {"test": 2})
    assert verify(config)[0] == 2
    with pytest.raises(ValueError, match="Unauthenticated"):
        verify(replace(config, trust=replace(config.trust, device="two")))
    key.chmod(0o644)
    with pytest.raises(PermissionError):
        verify(config)
    key.chmod(0o600)
    records = list(map(json.loads, config.audit.read_text().splitlines()))
    records[-1]["test"] = 3
    config.audit.write_text("".join(json.dumps(r) + "\n" for r in records))
    anchor = json.loads(config.anchor.read_text())
    anchor[1] = digest(records[-1])
    config.anchor.write_text(json.dumps(anchor))
    with pytest.raises(ValueError, match="Unauthenticated"):
        verify(config)
    with pytest.raises(ValueError, match="Unauthenticated"):
        append_event(config, {"test": 4})
    config.anchor.write_text(json.dumps(anchor[:2]))
    with pytest.raises(ValueError, match="Invalid local anchor"):
        verify(config)


def chained(tmp_path, *, queue=True):
    pytest.importorskip("cryptography")
    pytest.importorskip("nacl")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    public = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    path = tmp_path / "device.toml"
    path.write_text(
        'mode="enforce"\npolicy="snapshot"\naudit="events"\naudit_chain=true\n'
        + ('audit_queue_bytes=65536\naudit_key_file="key"\n' if queue else "")
        + f'[managed]\norganization="org"\nteam="dev"\ndevice="one"\npublic_key="{public}"\n'
    )
    (tmp_path / "key").write_bytes(os.urandom(32))
    (tmp_path / "key").chmod(0o600)
    return Config.load(path)


def test_hooks_append_and_queue_compacts_during_verification(tmp_path, monkeypatch):
    config = chained(tmp_path)
    from gjallarhorn import client, integrity

    # Compaction applies above half of the configured limit.
    for number in range(20):
        append_event(config, {"test": number, "padding": "x" * 2000})
    real = integrity.digest
    seen = []

    def busy(record):
        seen.append(record)
        if len(seen) == 1:
            append_event(config, {"test": "concurrent"})
            with (
                private_file(config.audit, os.O_RDONLY) as fd,
                os.fdopen(fd, "rb", closefd=False) as stream,
            ):
                stream.seek(0, os.SEEK_END)
                client._compact(config, stream)
            append_event(config, {"test": "after compaction"})
        return real(record)

    monkeypatch.setattr(integrity, "digest", busy)
    assert verify(config)[0] == 20
    monkeypatch.setattr(integrity, "digest", real)
    assert len(config.audit.read_text().splitlines()) == 1
    assert verify(config)[0] == 22


def test_verification_detects_a_file_cut_while_reading(tmp_path, monkeypatch):
    from gjallarhorn import integrity

    config = chained(tmp_path, queue=False)
    # More than one read buffer, so the cut is visible to the reader.
    for number in range(100):
        append_event(config, {"test": number, "padding": "x" * 2000})
    real = integrity.digest

    def cut(record):
        os.truncate(config.audit, 0)
        return real(record)

    monkeypatch.setattr(integrity, "digest", cut)
    with pytest.raises(ValueError, match="Truncated queue"):
        verify(config)
