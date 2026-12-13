"""Claude Code PreToolUse:Bash input and output. Never evaluate shell code."""

import json

from .policy import Bash, Response

MAX_EVENT = 1024 * 1024


def _unique(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return fields


def _invalid_constant(value):
    raise ValueError("Invalid JSON number")


def decode(raw: bytes) -> Bash:
    if len(raw) > MAX_EVENT:
        raise ValueError("Oversized event")
    event = json.loads(
        raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant
    )
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        raise ValueError("Unexpected event")
    tool = event.get("tool_input")
    if event.get("tool_name") != "Bash" or not isinstance(tool, dict):
        raise ValueError("Expected Bash")
    return Bash(tool.get("command"))


def encode(response: Response, reason: str) -> str:
    if response is Response.CONTINUE:
        return ""
    return json.dumps(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow" if response is Response.APPROVE else "deny",
                "permissionDecisionReason": f"Gjallarhorn: {reason}",
            }
        }
    )
