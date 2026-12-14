# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "src/gjallarhorn/skills/gjallarhorn-setup/scripts/preflight.py"
)


@pytest.mark.parametrize("profile", ["standalone", "managed", "server"])
def test_skill_inventory_and_replay(tmp_path, profile):
    state = tmp_path / "existing"
    state.mkdir()
    original = {
        "device.token": b"never print this",
        "session.json": b"{}",
        "device.toml": b"preserve",
    }
    for name, data in original.items():
        (state / name).write_bytes(data)
    command = [
        sys.executable,
        "-I",
        str(SCRIPT),
        "--state",
        str(state),
        "--profile",
        profile,
        "--app",
        str(tmp_path),
    ]

    def invoke(*args, code=0):
        proc = subprocess.run([*command, *args], capture_output=True, check=False)
        assert proc.returncode == code and not proc.stderr
        assert original["device.token"] not in proc.stdout
        return json.loads(proc.stdout)

    assert invoke()["cli"] == "absent"
    assert not invoke("--probe", code=1)["isolated_probe"]
    (tmp_path / "venv").symlink_to(sys.prefix, target_is_directory=True)
    assert invoke("--probe")["isolated_probe"]
    assert invoke("--probe")["isolated_probe"]
    assert {f.name: f.read_bytes() for f in state.iterdir()} == original
