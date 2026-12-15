# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
from dataclasses import replace

import pytest

from gjallarhorn.integrity import digest, verify
from gjallarhorn.local import Config, append_event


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
