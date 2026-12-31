# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Claude Code PreToolUse input and output. Never evaluate shell code."""

import hashlib
import json
import re
import shlex
import sys
from pathlib import Path

from .actions import Action, parse_action, printable_path
from .json_input import MAX_EVENT, decode_json
from .policy import Bash, Mode, Response

TOOL_KINDS = {
    "claude_edit": "file.edit",
    "claude_read": "file.read",
    "claude_write": "file.write",
    "claude_mcp": "mcp.call",
}
# A new host option must not inherit a decision made without it.
OPTIONS = {
    "Bash": {"command", "description", "timeout", "run_in_background"},
    "PowerShell": {"command", "description", "timeout", "run_in_background"},
    "Read": {"file_path", "offset", "limit", "pages", "allow_large"},
}


def decode(raw: bytes, tool_name: str = "Bash") -> Bash:
    if len(raw) > MAX_EVENT:
        raise ValueError("Oversized event")
    event = decode_json(raw)
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        raise ValueError("Unexpected event")
    tool = event.get("tool_input")
    if event.get("tool_name") != tool_name or not isinstance(tool, dict):
        raise ValueError(f"Expected {tool_name}")
    if set(tool) - OPTIONS[tool_name]:
        raise ValueError(f"Unknown {tool_name} option")
    # The same command runs with the same rights, so it gets the same decision.
    if type(tool.get("run_in_background", False)) is not bool:
        raise ValueError("Invalid background option")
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


def decode_file(raw: bytes, *, write: bool) -> Action:
    """The registered handler fixes the tool. Never open the requested path."""
    if len(raw) > MAX_EVENT:
        raise ValueError("Oversized event")
    event = decode_json(raw)
    if (
        not isinstance(event, dict)
        or event.get("hook_event_name") != "PreToolUse"
        or event.get("tool_name") != ("Write" if write else "Read")
    ):
        raise ValueError("Unexpected event")
    tool = event.get("tool_input")
    if not isinstance(tool, dict) or "file_path" not in tool:
        raise ValueError("Unsupported file input")
    if not write:
        # Authorize the entire path. Ranges only narrow a host read and `allow_large`
        # only lifts the host's size limit.
        if set(tool) - OPTIONS["Read"]:
            raise ValueError("Unsupported read option")
        if type(tool.get("allow_large", False)) is not bool or not isinstance(
            tool.get("pages", ""), str
        ):
            raise ValueError("Invalid read option")
        for field in ("offset", "limit"):
            if field in tool and (type(tool[field]) is not int or tool[field] < (field == "limit")):
                raise ValueError("Invalid read range")
        return parse_action({"kind": "file.read", "path": tool["file_path"]})
    if set(tool) != {"file_path", "content"}:
        raise ValueError("Unsupported write option")
    content = tool["content"]
    if not isinstance(content, str) or "\0" in content:
        raise ValueError("Expected text")
    return parse_action(
        {
            "kind": "file.write",
            "path": tool["file_path"],
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        }
    )


def decode_edit(raw: bytes) -> Action:
    if len(raw) > MAX_EVENT:
        raise ValueError("Oversized event")
    event = decode_json(raw)
    if (
        not isinstance(event, dict)
        or event.get("hook_event_name") != "PreToolUse"
        or event.get("tool_name") != "Edit"
    ):
        raise ValueError("Unexpected event")
    tool = event.get("tool_input")
    if (
        not isinstance(tool, dict)
        or set(tool) - {"file_path", "old_string", "new_string", "replace_all"}
        or not all(
            isinstance(tool.get(k), str) and "\0" not in tool[k]
            for k in ("old_string", "new_string")
        )
        or type(tool.get("replace_all", False)) is not bool
    ):
        raise ValueError("Unsupported edit")
    body = [tool["old_string"], tool["new_string"], tool.get("replace_all", False)]
    digest = hashlib.sha256(json.dumps(body, separators=(",", ":")).encode()).hexdigest()
    return parse_action({"kind": "file.edit", "path": tool.get("file_path"), "sha256": digest})


def decode_mcp(raw: bytes) -> Action:
    if len(raw) > MAX_EVENT:
        raise ValueError("Oversized event")
    event = decode_json(raw)
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        raise ValueError("Unexpected event")
    name = event.get("tool_name")
    if not isinstance(name, str) or not name.startswith("mcp__") or "___" in name:
        raise ValueError("Unexpected tool name")
    _, server, tool = name.split("__")
    if event.get("mcp_server_name", server) != server or event.get("mcp_tool_name", tool) != tool:
        raise ValueError("Conflicting MCP identifiers")
    return parse_action(
        {"kind": "mcp.call", "server": server, "tool": tool, "arguments": event.get("tool_input")}
    )


def option_hint(raw: bytes) -> str:
    """Name an unsupported host option and the way out. Never repeat its value."""
    try:
        event = decode_json(raw)
        if not isinstance(event["tool_input"], dict):
            return ""
        extra = set(event["tool_input"]) - OPTIONS[event["tool_name"]]
    except (ValueError, TypeError, KeyError, RecursionError):
        return ""
    if "dangerouslyDisableSandbox" in extra:
        return "Unsupported option dangerouslyDisableSandbox. Retry without it and keep the sandbox enabled."
    # The host defines option names, but only an identifier is safe to repeat.
    names = sorted(name for name in extra if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,39}", name))
    if not extra:
        return ""
    return (
        f"Unsupported option {names[0] if names else '(unprintable name)'}. Retry without it. "
        "If the host always sends it, check for a Gjallarhorn update."
    )


def encode(response: Response, reason: str, *, notice: bool = False) -> str:
    if response is Response.CONTINUE:
        if notice:
            return json.dumps({"systemMessage": "Gjallarhorn " + reason})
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


def hook_settings(
    binary: Path, config: Path, mode: Mode, *, tools: tuple[str, ...] = ("Bash",), timeout: int = 5
) -> dict:
    """Keep the original Bash-only registration unless the operator chooses tools."""
    if any(not path.is_absolute() or not printable_path(str(path)) for path in (binary, config)):
        raise ValueError("Expected printable absolute paths")
    if (
        not tools
        or len(set(tools)) != len(tools)
        or set(tools) - {"Bash", "PowerShell", "Read", "Write", "Edit", "MCP"}
    ):
        raise ValueError("Invalid tool selection")
    handlers = []
    for tool in tools:
        args = [str(binary), "hook", "--config", str(config)]
        if tool != "Bash":
            if mode is Mode.DELEGATE and tool != "PowerShell":
                raise ValueError("Delegation unavailable for this tool")
            args.extend(["--tool", tool])
        hook = {"type": "command", "command": shlex.join(args), "timeout": timeout}
        if sys.platform == "win32":
            # Without a shell the paths need no quoting for either Git Bash or PowerShell.
            hook.update(command=args[0], args=args[1:])
        if mode is not Mode.OBSERVE:
            hook["onFailure"] = "block"
        matcher = "^mcp__" if tool == "MCP" else f"^{tool}$"
        handlers.append({"matcher": matcher, "hooks": [hook]})
    return {"hooks": {"PreToolUse": handlers}}
