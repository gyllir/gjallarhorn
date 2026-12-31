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


@pytest.mark.skipif(sys.platform == "win32", reason="Needs POSIX")
def test_managed_diagnosis_accepts_a_relative_folder(tmp_path):
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    (tmp_path / "venv").symlink_to(sys.prefix, target_is_directory=True)
    key = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    pilot = tmp_path / "pilot"
    pilot.mkdir(mode=0o700)
    (pilot / "device.toml").write_text(
        f"""mode="enforce"
policy="snapshot.json"
audit="events.jsonl"
[managed]
organization="demo"
team="A"
device="laptop"
public_key="{key}"
"""
    )
    command = [sys.executable, "-I", str(SCRIPT), "--profile", "managed", "--diagnose"]
    command += ["--state", "pilot", "--app", ".", "--url", "https://example.invalid"]
    result = subprocess.run(command, capture_output=True, check=False, cwd=tmp_path)
    assert json.loads(result.stdout) == {"policy": "missing", "queue": "empty", "pending": False}


@pytest.mark.skipif(sys.platform == "win32", reason="Needs POSIX")
def test_probe_does_not_depend_on_the_umask(tmp_path):
    (tmp_path / "venv").symlink_to(sys.prefix, target_is_directory=True)
    command = [sys.executable, "-I", str(SCRIPT), "--profile", "standalone", "--probe"]
    out = subprocess.check_output([*command, "--app", str(tmp_path)], umask=0o002)
    assert json.loads(out)["isolated_probe"]


@pytest.mark.skipif(sys.platform == "win32", reason="Needs POSIX")
@pytest.mark.parametrize("language", ["en", "de"])
def test_diagnosis_reports_a_warning_of_the_validation(tmp_path, language):
    (tmp_path / "venv").symlink_to(sys.prefix, target_is_directory=True)
    config = tmp_path / "device.toml"
    config.write_text(
        f'mode="enforce"\nlanguage="{language}"\npolicy="rules.toml"\naudit="events.jsonl"\n'
    )
    rules = tmp_path / "rules.toml"
    policy = 'version=3\nrevision="private"\nrules=[{id="first",argv=["%s"],effect="allow"}]\n'
    rules.write_text(policy % "pwd")
    audit = tmp_path / "events.jsonl"
    audit.touch(0o600)
    command = [sys.executable, "-I", str(SCRIPT), "--profile", "standalone", "--diagnose"]

    def diagnose():
        result = subprocess.run(
            [*command, "--app", str(tmp_path), "--state", str(tmp_path)],
            capture_output=True,
            check=False,
        )
        assert not result.stderr
        return result.returncode, json.loads(result.stdout)

    assert diagnose() == (0, {"configuration": "valid"})
    audit.chmod(0o644)
    assert diagnose() == (1, {"configuration": "warning", "reason": "audit_unavailable"})
    audit.chmod(0o600)
    rules.write_text(rules.read_text() + '[judge]\nprofile="local"\nshare="command"\n')
    assert diagnose() == (1, {"configuration": "warning", "reason": "judge_unused"})
    with config.open("a") as file:
        file.write(
            '[judge]\nprofile="local"\nprovider="ollama_chat"\nport=9\nmodel="m"\n'
            "allow_command=true\nexplain=true\ntimeout_ms=1000\nmax_calls_per_day=9\n"
            "cost_per_call_micros=2\nmax_cost_per_day_micros=1\n"
        )
    assert diagnose() == (1, {"configuration": "warning", "reason": "judge_unused"})
    config.write_text(config.read_text().partition("[judge]")[0])
    # A note about an allow rule is no fault of the installation.
    rules.write_text(policy % "pytest")
    assert diagnose() == (0, {"configuration": "valid"})


@pytest.mark.skipif(sys.platform == "win32", reason="Needs POSIX")
def test_diagnosis_reports_a_missing_shell_parser(tmp_path):
    (tmp_path / "venv").symlink_to(sys.prefix, target_is_directory=True)
    (tmp_path / "device.toml").write_text(
        'mode="enforce"\npolicy="rules.toml"\naudit="events.jsonl"\n'
        f'shell_parser_socket="{tmp_path / "absent"}"\n'
    )
    (tmp_path / "rules.toml").write_text(
        'version=3\nrevision="private"\nshell_check="external"\n'
        'rules=[{id="first",argv=["pwd"],effect="allow"}]\n'
    )
    command = [sys.executable, "-I", str(SCRIPT), "--profile", "standalone", "--diagnose"]
    result = subprocess.run(
        [*command, "--app", str(tmp_path), "--state", str(tmp_path)],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1 and not result.stderr
    assert json.loads(result.stdout) == {
        "configuration": "warning",
        "reason": "shell_parser_unavailable",
    }
