# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Experimental Linux shell fixture format. No installed Kiro host verified."""

from .json_input import MAX_EVENT, decode_json
from .policy import Bash


def decode(raw: bytes) -> Bash:
    if len(raw) > MAX_EVENT:
        raise ValueError("Oversized event")
    event = decode_json(raw)
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        raise ValueError("Unexpected event")
    if event.get("tool_name") not in ("shell", "execute_bash", "execute_cmd"):
        raise ValueError("Expected a shell tool")
    tool = event.get("tool_input")
    if "parameters" in event or not isinstance(tool, dict) or set(tool) != {"command"}:
        raise ValueError("Unexpected shell input")
    if "cwd" in event and not isinstance(event["cwd"], str):
        raise ValueError("Invalid cwd")
    return Bash(tool["command"], event.get("cwd"))
