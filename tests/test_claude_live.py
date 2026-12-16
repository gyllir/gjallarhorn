# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""The Claude Code decoder against an event reconstructed from a Claude Code 2.1.345 recording."""

import json
from pathlib import Path

import pytest

from gjallarhorn import claude

LIVE = (Path(__file__).parents[1] / "examples" / "claude-live-bash.json").read_bytes()


def live(**tool):
    event = json.loads(LIVE)
    event["tool_input"].update(tool)
    return json.dumps(event).encode()


def test_recorded_claude_code_event_decodes():
    bash = claude.decode(LIVE)
    assert (bash.command, bash.cwd) == ("git status", "/home/dev/ws")


@pytest.mark.parametrize(
    "tool,message",
    [
        # A real Claude Code Bash parameter: it runs the command outside the sandbox.
        ({"dangerouslyDisableSandbox": True}, "Unknown Bash option"),
        ({"run_in_background": True}, "Unsupported background option"),
        ({"unexpected": 1}, "Unknown Bash option"),
        ({"timeout": 0}, "Invalid timeout"),
    ],
)
def test_option_that_changes_execution_is_rejected(tool, message):
    with pytest.raises(ValueError, match=message):
        claude.decode(live(**tool))
