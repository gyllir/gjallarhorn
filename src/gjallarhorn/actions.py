# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Immutable inputs shared by policy rules, adapters and simulations."""

import json
import re
from dataclasses import dataclass
from typing import ClassVar
from urllib.parse import urlsplit


def label(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", value):
        raise ValueError("Invalid identifier")
    return value


def printable_path(value: str) -> bool:
    # Ordinary names can contain these spaces and joiners. The reviewer sees them escaped.
    return re.sub("[\u00a0\u202f\u3000\u200c\u200d]", " ", value).isprintable()


def _path(value: str) -> str:
    if isinstance(value, str) and re.match(r"[A-Za-z]:[\\/]", value):
        # Windows ignores case and accepts both separators. It also drops trailing dots and
        # spaces, and a colon opens another stream of the same file.
        value = value.replace("\\", "/").lower()
        parts = value[3:].split("/") if len(value) > 3 else []
        if not printable_path(value) or any(
            part.endswith((".", " ")) or not part or ":" in part for part in parts
        ):
            raise ValueError("Expected a literal absolute path")
        return value
    if (
        not isinstance(value, str)
        or not value.startswith("/")
        or not printable_path(value)
        or (value != "/" and any(part in ("", ".", "..") for part in value.split("/")[1:]))
    ):
        raise ValueError("Expected a literal absolute path")
    return value


@dataclass(frozen=True)
class Bash:
    kind: ClassVar[str] = "shell.exec"
    command: str
    cwd: str | None = None

    def __post_init__(self):
        if not isinstance(self.command, str) or not self.command.strip() or "\0" in self.command:
            raise ValueError("Invalid command")
        self.command.encode("utf-8")
        if self.cwd is not None:
            object.__setattr__(self, "cwd", _path(self.cwd))


@dataclass(frozen=True)
class PowerShell(Bash):
    """The original command with its normalized reading. Rules and classes use the reading."""

    # A value that a cmdlet stores keeps its backslashes. Only an allow has to notice them.
    reading: str = ""


def analyzed(action):
    """The text that rules and classes apply to."""
    if not isinstance(action, PowerShell):
        return action
    return Bash(action.reading.replace("\\", "/"), action.cwd)


def stores_backslash(action) -> bool:
    """Whether `analyzed` shows a stored value differently, so that no allow rule can match."""
    return isinstance(action, PowerShell) and "\\" in action.reading


def _file(value: str) -> str:
    path = _path(value)
    # A short name such as `SECRET~1` would hide the real one from a rule.
    if path[1:2] == ":" and any(
        re.fullmatch(r"(?=[^.]{1,8}(?:[.]|$))[^.]*~[0-9]+(?:[.][^.]{1,3})?", part)
        for part in re.split(r"[\\/]", value)
    ):
        raise ValueError("Use the long file name")
    return path


@dataclass(frozen=True)
class FileRead:
    kind: ClassVar[str] = "file.read"
    path: str


@dataclass(frozen=True)
class FileWrite:
    kind: ClassVar[str] = "file.write"
    path: str
    sha256: str


@dataclass(frozen=True)
class FileEdit:
    kind: ClassVar[str] = "file.edit"
    path: str
    sha256: str


@dataclass(frozen=True)
class FilePatch:
    kind: ClassVar[str] = "file.patch"
    paths: tuple[str, ...]
    sha256: str


@dataclass(frozen=True)
class HttpRequest:
    kind: ClassVar[str] = "http.request"
    method: str
    url: str


@dataclass(frozen=True)
class McpCall:
    kind: ClassVar[str] = "mcp.call"
    server: str
    tool: str
    arguments_json: str


type Action = Bash | FileRead | FileWrite | FileEdit | FilePatch | HttpRequest | McpCall


def _validate_json(value, depth=0):
    if depth > 16:
        raise ValueError("Nested too deeply")
    if isinstance(value, dict):
        for key, child in value.items():
            key.encode()
            _validate_json(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _validate_json(child, depth + 1)
    elif isinstance(value, str):
        value.encode()
    elif type(value) not in (int, bool, type(None)):
        raise ValueError("Unsupported argument type")


def parse_action(data: object) -> Action:
    if not isinstance(data, dict):
        raise TypeError("Expected an action")
    kind = data.get("kind")
    fields = set(data) - {"kind"}
    if kind == Bash.kind and fields in ({"command"}, {"command", "cwd"}):
        return Bash(data["command"], _path(data["cwd"]) if "cwd" in data else None)
    if kind == FileRead.kind and fields == {"path"}:
        return FileRead(_file(data["path"]))
    if kind == FilePatch.kind and fields == {"paths", "sha256"}:
        paths = data["paths"]
        digest = data["sha256"]
        if (
            isinstance(paths, list)
            and 1 <= len(paths) <= 1024
            and isinstance(digest, str)
            and re.fullmatch(r"[a-f0-9]{64}", digest)
        ):
            return FilePatch(tuple(_file(p) for p in paths), digest)
    if kind in (FileWrite.kind, FileEdit.kind) and fields == {"path", "sha256"}:
        digest = data["sha256"]
        if isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest):
            return (FileWrite if kind == FileWrite.kind else FileEdit)(_file(data["path"]), digest)
    if kind == HttpRequest.kind and fields == {"method", "url"}:
        url = data["url"]
        if (
            data["method"] in ("GET", "HEAD")
            and isinstance(url, str)
            and re.fullmatch(r"https://[a-z0-9][a-z0-9.-]*(?:/[a-zA-Z0-9./_~-]*)?", url)
        ):
            path = urlsplit(url).path
            if "//" in path:
                raise ValueError("Invalid URL path")
            if path and path != "/":
                _path(path.removesuffix("/"))
            return HttpRequest(data["method"], url)
    if kind == McpCall.kind and fields == {"server", "tool", "arguments"}:
        args = data["arguments"]
        if isinstance(args, dict):
            _validate_json(args)
            return McpCall(
                label(data["server"]),
                label(data["tool"]),
                json.dumps(args, sort_keys=True, separators=(",", ":")),
            )
    raise ValueError("Unsupported action")
