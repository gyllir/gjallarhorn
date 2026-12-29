# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Operator-declared identity and upper bound on the tools of a managed agent."""

from dataclasses import dataclass
from typing import Any

from .actions import label

KINDS = frozenset(
    {"shell.exec", "file.read", "file.write", "file.edit", "file.patch", "mcp.call", "http.request"}
)
HOSTS = frozenset({"claude_code", "codex", "copilot", "kiro", "action_json"})


@dataclass(frozen=True)
class Agent:
    host: str
    model: str
    repository: str
    task: str
    kinds: tuple[str, ...]
    parent: str | None = None

    @classmethod
    def parse(cls, raw):
        if not isinstance(raw, dict) or not isinstance(raw.get("kinds"), list):
            raise TypeError("Expected agent registration")
        fields: dict[str, Any] = raw | {"kinds": tuple(raw["kinds"])}
        return cls(**fields)

    def __post_init__(self):
        if (
            self.host not in HOSTS
            or not isinstance(self.kinds, tuple)
            or not self.kinds
            or not set(self.kinds) <= KINDS
            or len(set(self.kinds)) != len(self.kinds)
        ):
            raise ValueError("Invalid agent capabilities")
        for value in (self.model, self.repository, self.task):
            label(value)
        if self.parent is not None:
            label(self.parent)

    def permits(self, source: str, kind: str) -> bool:
        host = (
            "claude_code"
            if source
            in ("claude_read", "claude_write", "claude_edit", "claude_mcp", "claude_powershell")
            else source
        )
        return host == self.host and kind in self.kinds
