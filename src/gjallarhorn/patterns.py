# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Rule actions that cover a path or an MCP tool. For restrictions only."""

import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from typing import ClassVar

from .actions import Action, FileEdit, FilePatch, FileWrite, McpCall, _file, label
from .catalog import _spellings


class RulePathError(ValueError):
    """Fixed diagnostic for a rule path that could never match."""


class BroadRuleError(ValueError):
    """Fixed diagnostic for an allow without the full action."""


# Rules cannot contain `?`, so no other rule covers an example by its made-up part.
_ANY = "?"


@lru_cache(maxsize=1024)
def _names(path: str) -> tuple[str, ...]:
    """Every spelling that can mean the same file, with a slash at the end."""
    # Here `*` is part of a file name. `?` keeps _spellings from cutting it off.
    names = _spellings(path.replace("*", _ANY))
    # Git Bash writes `C:/` as `/c/`.
    names |= {re.sub(r"^/([A-Za-z])(?=/|$)", r"\1:", name) for name in names}
    # macOS also ignores how an accent is encoded.
    return tuple(
        unicodedata.normalize("NFD", name.casefold()).rstrip("/") + "/" for name in names if name
    )


@dataclass(frozen=True)
class FileChange:
    kind: ClassVar[str] = "file.change"
    kinds: ClassVar[tuple[str, ...]] = (FileWrite.kind, FileEdit.kind, FilePatch.kind)
    path: str

    @property
    def _absolute(self) -> bool:
        return bool(re.match(r"/|[a-z]:/", self.path))

    def covers(self, action: Action) -> bool:
        if isinstance(action, FilePatch):
            paths = action.paths
        elif isinstance(action, (FileWrite, FileEdit)):
            paths = (action.path,)
        else:
            return False
        targets = [name for path in paths for name in _names(path)]
        if self._absolute:
            return any(name.startswith(_names(self.path)) for name in targets)
        return any("/" + own in name for own in _names(self.path) for name in targets)

    def example(self) -> Action:
        path = self.path if self._absolute else f"/{_ANY}/{self.path}"
        return FileWrite(path, "0" * 64)


@dataclass(frozen=True)
class McpTool:
    kind: ClassVar[str] = McpCall.kind
    kinds: ClassVar[tuple[str, ...]] = (McpCall.kind,)
    server: str
    tool: str | None = None

    def covers(self, action: Action) -> bool:
        return (
            isinstance(action, McpCall)
            and action.server == self.server
            and self.tool in (None, action.tool)
        )

    def example(self) -> Action:
        return McpCall(self.server, self.tool or _ANY, f'{{"{_ANY}":""}}')


Pattern = FileChange | McpTool


def _rule_path(value: object) -> str:
    # `*`, `~` and variables would be taken literally and never match.
    if not isinstance(value, str) or not value or re.search(r"^[~$]|[*?]", value):
        raise RulePathError("Invalid rule path")
    # A folder may end with a separator.
    value = re.sub(r"(?<=[^:/\\])[/\\]$", "", value)
    try:
        if re.match(r"/|[A-Za-z]:[/\\]", value):
            return _file(value)
        if "\\" in value:
            raise ValueError("Expected forward slashes")
        return _file("/" + value)[1:]
    except ValueError:
        raise RulePathError("Invalid rule path") from None


def parse_pattern(data: object) -> Pattern | None:
    """Read an action that leaves out what may vary. None means it is an exact action."""
    if not isinstance(data, dict):
        return None
    fields = set(data) - {"kind"}
    if data.get("kind") == FileChange.kind and fields == {"path"}:
        return FileChange(_rule_path(data["path"]))
    if data.get("kind") == McpCall.kind and fields in ({"server"}, {"server", "tool"}):
        return McpTool(label(data["server"]), label(data["tool"]) if "tool" in data else None)
    return None
