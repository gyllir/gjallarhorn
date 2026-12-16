# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Kiro CLI shell hook input, reconstructed from a recorded 3.11.0 event.

See examples/kiro-live.json. The fixture values are synthetic.
"""

from .json_input import MAX_EVENT, decode_json
from .policy import Bash

SHELL_INPUT = {"command", "description", "cwd", "start_in_background", "timeout"}


def decode(raw: bytes) -> Bash:
    if len(raw) > MAX_EVENT:
        raise ValueError("Oversized event")
    event = decode_json(raw)
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        raise ValueError("Unexpected event")
    if event.get("tool_name") not in ("shell", "execute_bash", "execute_cmd"):
        raise ValueError("Expected a shell tool")
    tool = event.get("tool_input")
    if "parameters" in event or not isinstance(tool, dict) or "command" not in tool:
        raise ValueError("Unexpected shell input")
    # Kiro sends every field and uses null for the unset ones. A field that changes how the
    # command runs must not inherit approval from the command text, so each one is checked.
    if set(tool) - SHELL_INPUT:
        raise ValueError("Unknown shell option")
    if tool.get("start_in_background") is not None and tool["start_in_background"] is not False:
        raise ValueError("Unsupported background option")
    timeout = tool.get("timeout")
    if timeout is not None and (type(timeout) is not int or timeout <= 0):
        raise ValueError("Invalid timeout")
    if tool.get("description") is not None and not isinstance(tool["description"], str):
        raise ValueError("Invalid description")
    if tool.get("cwd") not in (None, event.get("cwd")):
        raise ValueError("Conflicting cwd")
    if "cwd" in event and not isinstance(event["cwd"], str):
        raise ValueError("Invalid cwd")
    return Bash(tool["command"], event.get("cwd"))
