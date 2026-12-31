# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

CLI = Path(sys.executable).with_name("gjallarhorn")
EXAMPLES = Path(__file__).parents[1] / "examples"


def settings(config):
    return subprocess.run(
        [CLI, "claude-settings", "--config", config], capture_output=True, check=False
    )


@pytest.mark.parametrize("mode", ["observe", "enforce", "delegate"])
def test_settings_are_scoped_and_executable(tmp_path, mode):
    config = tmp_path / "a team member's settings.toml"
    config.write_text(f'''mode="{mode}"
policy="policy.toml"
audit="log.jsonl"
''')
    (tmp_path / "policy.toml").write_text((EXAMPLES / "team-b.toml").read_text())
    before = sorted(tmp_path.iterdir())
    result = settings(config)
    assert result.returncode == 0
    assert sorted(tmp_path.iterdir()) == before
    fragment = json.loads(result.stdout)
    assert set(fragment) == {"hooks"}
    assert set(fragment["hooks"]) == {"PreToolUse"}
    (handler,) = fragment["hooks"]["PreToolUse"]
    assert handler["matcher"] == "^Bash$"
    (hook,) = handler["hooks"]
    assert hook.get("onFailure") == ("block" if mode != "observe" else None)
    assert shlex.split(hook["command"]) == [str(CLI), "hook", "--config", str(config)]
    response = subprocess.run(
        ["bash", "-c", hook["command"]],
        input=(EXAMPLES / "status.json").read_bytes(),
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    if mode == "observe":
        assert response.stdout == b""
    else:
        assert json.loads(response.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_invalid_config_never_emits_fragment(tmp_path):
    result = settings(tmp_path / "absent")
    assert result.returncode and not result.stdout
    result = settings(Path("examples/local.toml"))
    assert result.returncode and not result.stdout
    assert b"absolute path" in result.stderr


@pytest.mark.parametrize(
    "profile,expected",
    [
        ("minimal", ["^Bash$"]),
        ("standard", ["^Bash$", "^Write$", "^Edit$"]),
        ("extended", ["^Bash$", "^Write$", "^Edit$", "^Read$", "^mcp__"]),
    ],
)
def test_claude_profiles(profile, expected):
    cmd = [CLI, "claude-settings", "--config", EXAMPLES / "local.toml"]
    raw = subprocess.check_output([*cmd, "--profile", profile])
    rows = json.loads(raw)["hooks"]["PreToolUse"]
    assert [row["matcher"] for row in rows] == expected
    assert all(row["hooks"][0]["onFailure"] == "block" for row in rows)
    if profile == "minimal":
        legacy = subprocess.run(cmd, check=True, capture_output=True)
        assert raw == legacy.stdout
        assert b"Bash only" in legacy.stderr


def test_folder_names_with_wide_spaces(tmp_path):
    from gjallarhorn import claude, hosts
    from gjallarhorn.policy import Mode

    binary = tmp_path / "gjallarhorn"
    path = tmp_path / "\u958b\u767a\u3000\u74b0\u5883" / "device.toml"
    for settings in (
        claude.hook_settings(binary, path, Mode.GUARD),
        hosts.settings("codex", binary, path, Mode.GUARD, 5),
    ):
        assert path.parent.name in json.dumps(settings, ensure_ascii=False)
    for name in ("a\nb", "a\u202eb"):
        with pytest.raises(ValueError):
            claude.hook_settings(binary, tmp_path / name, Mode.GUARD)
        with pytest.raises(ValueError):
            hosts.settings("codex", binary, tmp_path / name, Mode.GUARD, 5)


def test_no_profile_downgrade_or_ambiguous_selection(tmp_path):
    path = tmp_path / "device.toml"
    path.write_text('mode="delegate"\npolicy="policy.toml"\naudit="events"\n')
    (tmp_path / "policy.toml").write_text((EXAMPLES / "team-b.toml").read_text())
    for args in (["standard"], ["extended"], ["unknown"], ["minimal", "--tool", "Bash"]):
        result = subprocess.run(
            [CLI, "claude-settings", "--config", path, "--profile", *args],
            capture_output=True,
            check=False,
        )
        assert result.returncode and not result.stdout
        if args == ["standard"]:
            assert b"Delegation unavailable" in result.stderr


def test_registration_conflicts_name_the_difference(tmp_path):
    from gjallarhorn import claude, hosts
    from gjallarhorn.activation import RegistrationConflict, _publish
    from gjallarhorn.policy import Mode

    binary, config = Path("/opt/app/gjallarhorn"), Path("/etc/app/private-name.toml")

    def registration(host="claude", *, path=config, tools=("Bash",), mode=Mode.ENFORCE, timeout=5):
        if host != "claude":
            return hosts.settings(host, binary, path, mode, timeout)
        return claude.hook_settings(binary, path, mode, tools=tools, timeout=timeout)

    def publish(target, data):
        return _publish(target, json.dumps(data).encode())

    other = Path("/etc/app/other.toml")
    tmp_path.chmod(0o700)
    target = tmp_path / "claude.json"
    assert publish(target, registration()) and not publish(target, registration())
    target.chmod(0o600)
    before = target.read_bytes()
    for changed, cause in (
        (registration(tools=("Bash", "Write")), "different tool profile"),
        (registration(path=other), "different program or configuration path"),
        (registration(mode=Mode.OBSERVE), "failure setting or timeout"),
        (registration(timeout=9), "failure setting or timeout"),
    ):
        with pytest.raises(RegistrationConflict, match=cause) as error:
            publish(target, changed)
        assert "private-name" not in str(error.value) and "/" not in str(error.value)
        assert target.read_bytes() == before
    for host in hosts.HOSTS:
        target = tmp_path / f"{host}.json"
        publish(target, registration(host))
        with pytest.raises(RegistrationConflict, match="configuration path"):
            publish(target, registration(host, path=other))
        target.write_text("{}")
        with pytest.raises(RegistrationConflict, match="not a registration"):
            publish(target, registration(host))


def test_windows_registration_conflict_names_the_path(tmp_path, monkeypatch):
    from gjallarhorn import claude
    from gjallarhorn.activation import _conflict
    from gjallarhorn.policy import Mode

    monkeypatch.setattr(claude.sys, "platform", "win32")

    def registration(name, timeout=5):
        settings = claude.hook_settings(
            tmp_path / "app.exe", tmp_path / name, Mode.ENFORCE, timeout=timeout
        )
        return json.dumps(settings).encode()

    first = registration("device.toml")
    assert "configuration path" in str(_conflict(first, registration("other.toml")))
    assert "timeout" in str(_conflict(first, registration("device.toml", 9)))


def test_existing_output_is_named(tmp_path):
    files = [tmp_path / name for name in ("device.toml", "hooks.json", "pins")]
    for path in files:
        path.write_text("{}")
    result = subprocess.run(
        [CLI, "seal-installation", "--output", files[2], "--file", files[0], "--file", files[1]],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1 and "already exists" in result.stderr


def test_reformatted_registration(tmp_path):
    from gjallarhorn.activation import RegistrationConflict, _publish

    target = tmp_path / "hooks"
    target.write_bytes(b'{"command": "hook"}')
    with pytest.raises(RegistrationConflict, match="formatting"):
        _publish(target, b'{"command":"hook"}')
    assert target.read_bytes() == b'{"command": "hook"}'


def test_verdict_timeout(tmp_path):
    from types import SimpleNamespace

    from gjallarhorn.activation import fragment
    from gjallarhorn.policy import Mode

    cfg = SimpleNamespace(
        mode=Mode.GUARD,
        endpoint=None,
        reviewer=SimpleNamespace(timeout=20),
        judge=SimpleNamespace(explain=False, timeout_ms=2000),
    )
    data = fragment(cfg, tmp_path / "device", "codex", None)
    assert data["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] == (
        52 if sys.platform == "win32" else 27
    )


def test_windows_selection(tmp_path, monkeypatch, capsys):
    import argparse

    from gjallarhorn import activation
    from gjallarhorn.local import Config

    monkeypatch.setitem(activation.PROFILES, "minimal", ("Bash", "PowerShell"))
    # Windows runners share the checkout. Load the configuration from a private directory.
    path = tmp_path / "local.toml"
    path.write_bytes((EXAMPLES / "local.toml").read_bytes())
    activation.fragment(Config.load(path), path, "claude", None)
    assert "Bash and PowerShell" in capsys.readouterr().err
    parser = argparse.ArgumentParser()
    activation.add_selection(parser)
    assert "Bash and PowerShell" in " ".join(parser.format_help().split())


@pytest.mark.skipif(sys.platform != "linux", reason="Linux publication")
@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_retry_after_publication(tmp_path, platform):
    from gjallarhorn.activation import RegistrationConflict, _publish

    target = tmp_path / "hooks"
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import os, sys
from pathlib import Path
from gjallarhorn import activation
link = os.link
def interrupted(*args, **kwargs):
    link(*args, **kwargs)
    os._exit(0)
os.link = interrupted
sys.platform = sys.argv[2]
activation.sync_directory = lambda directory: os._exit(0)
activation._publish(Path(sys.argv[1]), b'expected')
""",
            target,
            platform,
        ],
        check=True,
    )
    # Linux links as well where the file system cannot rename without replacing.
    assert platform == "linux" or target.stat().st_nlink == 2
    names = set(tmp_path.iterdir())
    with pytest.raises(RegistrationConflict):
        _publish(target, b"other")
    assert set(tmp_path.iterdir()) == names
    assert not _publish(target, b"expected")
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.skipif(sys.platform == "win32", reason="Needs POSIX")
@pytest.mark.parametrize("step", ["listed", "compared"])
def test_parallel_retry_after_publication(tmp_path, monkeypatch, step):
    from gjallarhorn import activation

    target = tmp_path / "hooks"
    target.write_bytes(b"expected")
    target.chmod(0o600)
    leftover = tmp_path / ".gjallarhorn-ab12_xyz"
    leftover.hardlink_to(target)
    # The other retry removes the name first.
    glob, same = Path.glob, os.path.samestat

    def listed(self, pattern):
        names = list(glob(self, pattern))
        leftover.unlink()
        return names

    def compared(one, two):
        leftover.unlink(missing_ok=True)
        return same(one, two)

    if step == "listed":
        monkeypatch.setattr(Path, "glob", listed)
    else:
        monkeypatch.setattr("os.path.samestat", compared)
    assert not activation._publish(target, b"expected")
    assert list(tmp_path.iterdir()) == [target]


@pytest.mark.skipif(sys.platform == "win32", reason="Needs POSIX")
@pytest.mark.parametrize("registration", ["hooks", ".gjallarhorn-settings", "tmpsettings"])
@pytest.mark.parametrize(
    "name", ["alias", "tmp-backup", ".gjallarhorn-backup", ".gjallarhorn-OLD_COPY"]
)
def test_other_links_to_a_registration_stay_refused(tmp_path, registration, name):
    from gjallarhorn.activation import _publish

    target = tmp_path / registration
    assert _publish(target, b"expected")
    alias = tmp_path / name
    alias.hardlink_to(target)
    with pytest.raises(PermissionError):
        _publish(target, b"expected")
    assert target.exists() and alias.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="Needs POSIX")
def test_leftover_of_an_older_version_is_named(tmp_path):
    from gjallarhorn.activation import RegistrationConflict, _publish

    target = tmp_path / "hooks"
    assert _publish(target, b"expected")
    leftover = tmp_path / "tmpab12_xyz"
    leftover.hardlink_to(target)
    with pytest.raises(RegistrationConflict, match='"tmpab12_xyz".*Delete') as error:
        _publish(target, b"expected")
    assert str(tmp_path) not in str(error.value)
    assert target.exists() and leftover.exists()
    leftover.unlink()
    assert not _publish(target, b"expected")
