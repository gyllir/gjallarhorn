# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Small adapters for supported Linux PreToolUse events. Never install hooks."""

import hashlib
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

from . import claude, kiro
from .actions import Action, Bash, parse_action, printable_path
from .json_input import MAX_EVENT, decode_json
from .policy import Mode, Response

HOSTS = ("codex", "copilot", "kiro")
_ABSOLUTE = re.compile(r"/|[A-Za-z]:[\\/]")
DYNAMIC = {"codex", "copilot"}
# Indented text that a tolerant reader could take for a header.
_HEADER = re.compile(
    r"\*{3}\s*(?:(?:(?:add|delete|update)\s*file|move\s*to|environment\s*id)\s*:"
    r"|end\s*of\s*file\b|(?:begin|end)\s*patch\b)",
    re.IGNORECASE,
)


def _patch(data: dict) -> Action:
    tool = data["tool_input"]
    if not isinstance(tool, dict) or set(tool) != {"command"}:
        raise ValueError("Invalid patch")
    text = tool["command"]
    if not isinstance(text, str) or "\0" in text:
        raise ValueError("Invalid patch")
    # Accept only line boundaries shared with the host's line iterator.
    normalized = text.replace("\r\n", "\n")
    if any(c in normalized for c in "\r\v\f\x1c\x1d\x1e\x85\u2028\u2029"):
        raise ValueError("Ambiguous patch line boundary")
    lines = normalized.removesuffix("\n").split("\n")
    if not lines or lines[0] != "*** Begin Patch" or lines[-1] != "*** End Patch":
        raise ValueError("Unsupported patch boundary")
    paths = []
    cwd = data.get("cwd")
    operation = ""
    can_move = False
    for line in lines[1:-1]:
        if line[:1].isspace() and _HEADER.match(line.lstrip()):
            raise ValueError("Ambiguous patch header")
        if not line.startswith("***"):
            can_move = False
            if operation == "*** Add File" and line.startswith("+"):
                continue
            if operation == "*** Update File" and (
                line.startswith((" ", "+", "-", "@@ ")) or line in ("", "@@")
            ):
                continue
            raise ValueError("Unsupported patch body")
        if line == "*** End of File" and operation == "*** Update File":
            operation = ""
            can_move = False
            continue
        marker, sep, name = line.partition(": ")
        if (
            marker not in ("*** Add File", "*** Delete File", "*** Update File", "*** Move to")
            or not sep
            or not name
            or name.strip() != name
        ):
            raise ValueError("Unsupported patch header")
        if marker == "*** Move to":
            if not can_move:
                raise ValueError("Unexpected patch move")
        else:
            operation = marker
        can_move = marker == "*** Update File"
        if not _ABSOLUTE.match(name):
            if not isinstance(cwd, str) or not _ABSOLUTE.match(cwd):
                raise ValueError("Missing working directory")
            name = cwd.rstrip("/\\") + "/" + name
        paths.append(name)
    return parse_action(
        {"kind": "file.patch", "paths": paths, "sha256": hashlib.sha256(text.encode()).hexdigest()}
    )


def decode(host: str, raw: bytes) -> Action:
    if len(raw) > MAX_EVENT:
        raise ValueError("Oversized event")
    if host == "kiro":
        return kiro.decode(raw)
    data = decode_json(raw)
    if not isinstance(data, dict):
        raise TypeError("Malformed event")
    if host == "codex":
        if data.get("hook_event_name") != "PreToolUse":
            raise ValueError("Unexpected event")
        name = data.get("tool_name")
        if name == "apply_patch":
            return _patch(data)
        if isinstance(name, str) and name.startswith("mcp__"):
            return claude.decode_mcp(raw)
        return claude.decode(raw)
    if host != "copilot" or data.get("toolName") != "bash":
        raise ValueError("Unsupported tool")
    args = data.get("toolArgs")
    if isinstance(args, str):
        args = decode_json(args.encode())
    if (
        not isinstance(args, dict)
        or set(args) - {"command", "description"}
        or not isinstance(args.get("description", ""), str)
    ):
        raise ValueError("Unsupported option")
    return Bash(args["command"], data.get("cwd"))


def settings(host: str, binary: Path, path: Path, mode: Mode, timeout: int) -> dict:
    if (
        mode is Mode.DELEGATE
        or not path.is_absolute()
        or any(not printable_path(str(p)) for p in (binary, path))
    ):
        raise ValueError("Unsupported host settings")
    args = [str(binary), "host-hook", "--host", host, "--config", str(path)]
    tool = shlex.join(args)
    if sys.platform == "win32":
        if host != "codex":
            raise ValueError("Unsupported host on Windows")
        tool = subprocess.list2cmdline(args)
    if host == "codex":
        return {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "^(Bash|apply_patch|mcp__.*)$",
                        "hooks": [{"type": "command", "command": tool, "timeout": timeout}],
                    }
                ]
            }
        }
    if host == "copilot":
        return {
            "version": 1,
            "hooks": {
                "preToolUse": [
                    {"type": "command", "bash": tool, "matcher": "^bash$", "timeoutSec": timeout}
                ]
            },
        }
    if host != "kiro":
        raise ValueError("Unsupported host")
    return {
        "version": "v1",
        "hooks": [
            {
                "trigger": "PreToolUse",
                "matcher": "shell",
                "name": "gjallarhorn",
                "action": {"type": "command", "command": tool},
                "timeout": timeout,
            }
        ],
    }


def emit(host: str, response: Response, message: str, notice: bool) -> int:
    if host == "kiro":
        if response == Response.BLOCK:
            print(message, file=sys.stderr)
            return 2
        if notice:
            # Kiro adds this to the agent's context. It documents no message to the person.
            print(message)
        return 0
    if response == Response.BLOCK:
        result = {"permissionDecision": "deny", "permissionDecisionReason": message}
        if host == "codex":
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", **result}}))
        else:
            print(json.dumps(result))
    elif notice:
        # Both formats address the person at the terminal, not only the agent.
        text = "Gjallarhorn " + message
        if host == "codex":
            print(json.dumps({"systemMessage": text}))
        else:
            print(json.dumps({"type": "progress", "message": text}))
    return 0
