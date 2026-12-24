# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""Common synthetic inputs for local previews and gateway evaluation."""

import json
from collections import defaultdict

from .actions import Bash
from .analysis import analyze
from .catalog import describe, recognized


def sample_action(command: str, language: str, disclosure: str) -> dict:
    if not isinstance(command, str) or not command or len(command.encode()) > 4096:
        raise ValueError("Invalid sample size")
    if language not in ("de", "en") or disclosure not in ("command", "analysis"):
        raise ValueError("Invalid sample settings")
    action = {
        "kind": "shell.exec",
        **analyze(command, semantic_hints=True).redacted(),
        "categories": list(recognized(Bash(command))),
        "reference": describe(Bash(command), language=language),
    }
    if disclosure == "command":
        action["command"] = command
    return action


def preview(lines, language, disclosure):
    if not isinstance(lines, list) or not 1 <= len(lines) <= 10:
        raise ValueError("Invalid sample count")
    groups: dict[str, list[int]] = defaultdict(list)
    for index, line in enumerate(lines, 1):
        if (
            not isinstance(line, list)
            or len(line) != 2
            or line[0] not in ("allow", "review", "deny")
        ):
            raise ValueError("Invalid sample")
        action = sample_action(line[1], language, disclosure)
        groups[json.dumps(action, sort_keys=True)].append(index)
    return {
        "distinct": len(groups),
        "conflicts": [ids for ids in groups.values() if len({lines[i - 1][0] for i in ids}) > 1],
    }
