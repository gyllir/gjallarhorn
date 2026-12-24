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
    assert invoke("--probe")["verified_responses"] == {"pwd": "continue", "git status": "block"}
    assert invoke("--probe")["isolated_probe"]
    assert {f.name: f.read_bytes() for f in state.iterdir()} == original


def test_top_level_skill_matches_wheel_sources():
    source = SCRIPT.parents[1]
    public = Path(__file__).resolve().parents[1] / "skills/gjallarhorn-setup"

    def files(directory):
        return {
            p.relative_to(directory): p.read_bytes()
            for p in directory.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        }

    assert files(public) == files(source)
    guide = (public / "references/operations.md").read_text()
    for term in ("`unclassified`", "`minimum_mode`", "`invalid_event`", "HTTP 422", "HTTP 409"):
        assert f"| {term}" in guide


def test_standalone_diagnosis_is_local_and_redacted(tmp_path):
    (tmp_path / "venv").symlink_to(sys.prefix, target_is_directory=True)
    config = tmp_path / "device.toml"
    config.write_text('mode="enforce"\npolicy="rules.toml"\naudit="events.jsonl"\n')
    policy = tmp_path / "rules.toml"
    policy.write_text(
        'revision="private-revision"\nrules=[{id="first",command="pwd",effect="allow"}]\n'
    )
    command = [
        sys.executable,
        "-I",
        str(SCRIPT),
        "--profile",
        "standalone",
        "--state",
        str(tmp_path),
        "--app",
        str(tmp_path),
        "--diagnose",
    ]
    assert json.loads(subprocess.check_output(command)) == {"configuration": "valid"}
    policy.write_text("invalid")
    result = subprocess.run(command, capture_output=True, check=False)
    assert result.returncode == 1 and not result.stderr
    assert json.loads(result.stdout) == {
        "configuration": "validation_failed",
        "reason": "invalid_toml",
    }
    policy.unlink()
    missing = subprocess.run(command, capture_output=True, check=False)
    assert missing.returncode == 1
    assert json.loads(missing.stdout) == {
        "configuration": "validation_failed",
        "reason": "missing_file",
    }
    assert not (tmp_path / "events.jsonl").exists()
    for extra in (["--probe"], ["--url", "https://example.invalid"]):
        assert subprocess.run([*command, *extra], capture_output=True, check=False).returncode == 2
