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
    # This pilot understands foreground Bash calls only. A new execution
    # option must not inherit delegated approval from the command alone.
    if set(tool) - {"command", "description", "timeout", "run_in_background"}:
        raise ValueError("Unknown Bash option")
    if tool.get("run_in_background", False) is not False:
        raise ValueError("Unsupported background option")
    if "timeout" in tool and (type(tool["timeout"]) is not int or tool["timeout"] <= 0):
        raise ValueError("Invalid timeout")
    if not isinstance(tool.get("description", ""), str):
        raise TypeError("Invalid description")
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
