"""Claude Code PreToolUse:Bash input and output. Never evaluate shell code."""

import json
import shlex
from pathlib import Path

from .json_input import MAX_EVENT, decode_json
from .policy import Bash, Mode, Response


def decode(raw: bytes) -> Bash:
    if len(raw) > MAX_EVENT:
        raise ValueError("Oversized event")
    event = decode_json(raw)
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
    command = tool.get("command")
    if not isinstance(command, str):
        raise TypeError("Expected command text")
    if "cwd" in event and not isinstance(event["cwd"], str):
        raise ValueError("Invalid cwd")
    return Bash(command, event.get("cwd"))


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


def hook_settings(binary: Path, config: Path, mode: Mode) -> dict:
    """Return a settings fragment for the dedicated Linux Bash handler."""
    if any(not path.is_absolute() or not str(path).isprintable() for path in (binary, config)):
        raise ValueError("Expected printable absolute paths")
    command = shlex.join([str(binary), "hook", "--config", str(config)])
    hook = {"type": "command", "command": command, "timeout": 5}
    if mode is not Mode.OBSERVE:
        hook["onFailure"] = "block"
    return {"hooks": {"PreToolUse": [{"matcher": "^Bash$", "hooks": [hook]}]}}
