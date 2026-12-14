# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
import json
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
